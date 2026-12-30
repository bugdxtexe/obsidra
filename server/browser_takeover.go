package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"obsidra/browser"
	pgdb "obsidra/db"
)

// Browser takeover timing defaults (spec Assumptions). Vars make deterministic
// tests possible without changing production behavior.
var (
	browserTakeoverIdleTimeout    = 15 * time.Minute
	browserTakeoverMaxDuration    = 60 * time.Minute
	browserTakeoverDisconnectWait = 10 * time.Second
	browserTakeoverWatchInterval  = 5 * time.Second
	browserTakeoverFrameInterval  = 150 * time.Millisecond
)

const browserTakeoverActor = "obsidra"

// browserTakeoverRuntime holds per-lease operation locks and active stream
// counts. The locks serialize agent browser actions with operator control and
// state transitions within this server process; DB row locks/unique index
// enforce the same state invariants across processes.
type browserTakeoverRuntime struct {
	mu             sync.Mutex
	locks          map[int64]*sync.Mutex
	streams        map[int64]int
	leaseActivity  map[int64]time.Time
	frameInterval  time.Duration
	disconnectWait time.Duration
	// Test seams: production leaves these nil. They let server tests exercise
	// live view/control and checkpoint success without launching an engine.
	testLive       func(ctx context.Context, leaseID int64) (browser.LiveController, error)
	testCheckpoint func(ctx context.Context, leaseID int64, meta browser.CheckpointMeta) (int, error)
}

func newBrowserTakeoverRuntime() *browserTakeoverRuntime {
	return &browserTakeoverRuntime{
		locks: map[int64]*sync.Mutex{}, streams: map[int64]int{},
		frameInterval: browserTakeoverFrameInterval, disconnectWait: browserTakeoverDisconnectWait,
	}
}

func (s *Server) takeoverRuntime() *browserTakeoverRuntime {
	s.takeoverOnce.Do(func() {
		applyBrowserTakeoverEnv()
		applyBrowserCleanupEnv()
		s.takeoverRT = newBrowserTakeoverRuntime()
	})
	return s.takeoverRT
}

// applyBrowserTakeoverEnv lets a deployment tune the handoff limits without
// changing code. Invalid or non-positive values are ignored so the safe
// defaults (15m idle / 60m max) remain in force.
func applyBrowserTakeoverEnv() {
	if raw := strings.TrimSpace(os.Getenv("OBSIDRA_BROWSER_TAKEOVER_IDLE_TIMEOUT")); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			browserTakeoverIdleTimeout = d
		}
	}
	if raw := strings.TrimSpace(os.Getenv("OBSIDRA_BROWSER_TAKEOVER_MAX_DURATION")); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			browserTakeoverMaxDuration = d
		}
	}
	if raw := strings.TrimSpace(os.Getenv("OBSIDRA_BROWSER_FRAME_INTERVAL")); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			browserTakeoverFrameInterval = d
		}
	}
}

func (rt *browserTakeoverRuntime) leaseLock(leaseID int64) *sync.Mutex {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.locks == nil {
		rt.locks = map[int64]*sync.Mutex{}
	}
	if m := rt.locks[leaseID]; m != nil {
		return m
	}
	m := &sync.Mutex{}
	rt.locks[leaseID] = m
	return m
}

func (rt *browserTakeoverRuntime) streamOpened(leaseID int64) {
	rt.mu.Lock()
	if rt.streams == nil {
		rt.streams = map[int64]int{}
	}
	rt.streams[leaseID]++
	if rt.leaseActivity == nil {
		rt.leaseActivity = map[int64]time.Time{}
	}
	rt.leaseActivity[leaseID] = browserCleanupNow()
	rt.mu.Unlock()
}

func (rt *browserTakeoverRuntime) streamClosed(leaseID int64) {
	rt.mu.Lock()
	if rt.streams != nil {
		if rt.streams[leaseID] > 0 {
			rt.streams[leaseID]--
		}
		if rt.streams[leaseID] == 0 {
			delete(rt.streams, leaseID)
		}
	}
	rt.mu.Unlock()
}

func (rt *browserTakeoverRuntime) hasStream(leaseID int64) bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.streams[leaseID] > 0
}

// touchLease records browser activity for the lease's idle-cleanup clock.
// The timestamp is process-local: startup reconciliation already expires any
// non-terminal lease left by a previous backend process.
func (rt *browserTakeoverRuntime) touchLease(leaseID int64) {
	if rt == nil || leaseID <= 0 {
		return
	}
	rt.mu.Lock()
	if rt.leaseActivity == nil {
		rt.leaseActivity = map[int64]time.Time{}
	}
	rt.leaseActivity[leaseID] = browserCleanupNow()
	rt.mu.Unlock()
}

func (rt *browserTakeoverRuntime) leaseLastActive(leaseID int64) (time.Time, bool) {
	if rt == nil || leaseID <= 0 {
		return time.Time{}, false
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	at, ok := rt.leaseActivity[leaseID]
	return at, ok
}

func (rt *browserTakeoverRuntime) forgetLease(leaseID int64) {
	if rt == nil || leaseID <= 0 {
		return
	}
	rt.mu.Lock()
	delete(rt.leaseActivity, leaseID)
	rt.mu.Unlock()
}

// browserTakeoverOpenLive returns the live controller for a lease, using the
// test seam when installed and otherwise opening/reattaching the supervised
// session through the browser manager.
func (s *Server) browserTakeoverOpenLive(ctx context.Context, leaseID int64) (browser.LiveController, error) {
	rt := s.takeoverRuntime()
	rt.mu.Lock()
	testLive := rt.testLive
	rt.mu.Unlock()
	if testLive != nil {
		return testLive(ctx, leaseID)
	}
	stack := s.m.browserSessionStackOf()
	if stack == nil {
		return nil, errors.New("browser session stack is unavailable")
	}
	session, err := stack.openSession(ctx, leaseID, browserSessionLeaseOwner)
	if err != nil {
		return nil, err
	}
	postRow, postFound, postErr := s.m.browserLeaseRowWhere(`WHERE id=$1`, leaseID)
	if postErr != nil || !postFound || pgdb.BrowserLeaseStatusTerminal(postRow.status) {
		_ = stack.closeSession(ctx, leaseID)
		if stack.sup != nil {
			_ = stack.sup.CloseLease(ctx, leaseID)
		}
		if postErr != nil {
			return nil, fmt.Errorf("browser lease %d could not be verified after opening live control", leaseID)
		}
		return nil, fmt.Errorf("browser lease %d ended while opening live control", leaseID)
	}
	lc, ok := session.(browser.LiveController)
	if !ok {
		return nil, browser.ErrLiveControlUnsupported
	}
	return lc, nil
}

// registerBrowserTakeoverRoutes adds the operator HTTP/WebSocket surface.
func (s *Server) registerBrowserTakeoverRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/tasks/{id}/browser/leases", s.browserTakeoverList)
	mux.HandleFunc("GET /api/tasks/{id}/browser/leases/{leaseID}/takeover", s.browserTakeoverGet)
	mux.HandleFunc("POST /api/tasks/{id}/browser/leases/{leaseID}/takeover", s.browserTakeoverStartControlled)
	mux.HandleFunc("POST /api/tasks/{id}/browser/leases/{leaseID}/pause", s.browserTakeoverPause)
	mux.HandleFunc("POST /api/tasks/{id}/browser/leases/{leaseID}/release", s.browserTakeoverRelease)
	mux.HandleFunc("POST /api/tasks/{id}/browser/leases/{leaseID}/resume", s.browserTakeoverResume)
	mux.HandleFunc("POST /api/tasks/{id}/browser/leases/{leaseID}/recover", s.browserTakeoverRecover)
	mux.HandleFunc("GET /api/tasks/{id}/browser/leases/{leaseID}/takeover/events", s.browserTakeoverEvents)
	mux.HandleFunc("GET /api/tasks/{id}/browser/leases/{leaseID}/takeover/stream", s.browserTakeoverStream)
}

func browserTakeoverPathIDs(r *http.Request) (taskID, leaseID int64, ok bool) {
	taskID, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
	if err != nil || taskID <= 0 {
		return 0, 0, false
	}
	leaseID, err = strconv.ParseInt(strings.TrimSpace(r.PathValue("leaseID")), 10, 64)
	if err != nil || leaseID <= 0 {
		return taskID, 0, false
	}
	return taskID, leaseID, true
}

func browserTakeoverLeaseStreamable(row browserLeaseRow) bool {
	if row.status != pgdb.BrowserLeaseStatusActive && row.status != pgdb.BrowserLeaseStatusDegraded {
		return false
	}
	if row.expiresAt != nil && !row.expiresAt.After(time.Now()) {
		return false
	}
	return true
}

func browserTakeoverEngineCaps(engine string) (storage, live bool) {
	// Keep this aligned with the engine capability contract. Obscura CDP
	// supports storage-state checkpoints and live control. Playwright MCP
	// supports a read-only live view through the lease adapter but has no
	// storage-state checkpoint surface, so operator takeover stays ineligible.
	engine = strings.ToLower(strings.TrimSpace(engine))
	storage = engine == browser.ObscuraCDPEngine
	live = engine == browser.ObscuraCDPEngine || engine == browser.PlaywrightMCPEngine
	return storage, live
}

func (s *Server) browserTakeoverLeaseRows(ctx context.Context, taskID int64) ([]browserLeaseRow, error) {
	rows, err := s.m.pg.QueryContext(ctx, `SELECT id,task_id,intent_id,engine,profile_path,status,awaiting_operation,artifact_root,expires_at,COALESCE(last_detail,'')
FROM browser_leases WHERE task_id=$1 ORDER BY id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []browserLeaseRow
	for rows.Next() {
		var row browserLeaseRow
		var intent sql.NullInt64
		var expires sql.NullTime
		if err := rows.Scan(&row.id, &row.taskID, &intent, &row.engine, &row.profilePath, &row.status, &row.awaiting, &row.artifactRoot, &expires, &row.lastDetail); err != nil {
			return nil, err
		}
		if intent.Valid && intent.Int64 > 0 {
			v := intent.Int64
			row.intentID = &v
		}
		if expires.Valid {
			v := expires.Time
			row.expiresAt = &v
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func (s *Server) browserTakeoverRow(ctx context.Context, taskID, leaseID int64) (browserLeaseRow, bool, error) {
	return s.m.browserLeaseRowWhere(`WHERE id=$1 AND task_id=$2`, leaseID, taskID)
}

func browserTakeoverView(t *pgdb.BrowserTakeover) map[string]any {
	if t == nil {
		return nil
	}
	m := map[string]any{
		"id": t.ID, "lease_id": t.LeaseID, "task_id": t.TaskID, "operator": t.Operator,
		"state": t.State, "started_at": t.StartedAt, "last_activity_at": t.LastActivityAt,
		"idle_deadline_at": t.IdleDeadlineAt, "max_deadline_at": t.MaxDeadlineAt,
		"checkpoint_status": t.CheckpointStatus, "checkpoint_error": t.CheckpointError,
	}
	if t.EndedAt != nil {
		m["ended_at"] = *t.EndedAt
	}
	if t.EndReason != "" {
		m["end_reason"] = t.EndReason
	}
	if t.CheckpointSeq != nil {
		m["checkpoint_seq"] = *t.CheckpointSeq
	}
	if t.State == pgdb.BrowserTakeoverControlled {
		m["controller"] = t.Operator
	} else {
		m["controller"] = ""
	}
	return m
}

func (s *Server) browserTakeoverLeaseView(row browserLeaseRow, active *pgdb.BrowserTakeover, actor string) map[string]any {
	storage, live := browserTakeoverEngineCaps(row.engine)
	expired := row.expiresAt != nil && !row.expiresAt.After(time.Now())
	eligible := active == nil || (active.State == pgdb.BrowserTakeoverPaused && active.Operator == actor)
	reason := ""
	switch {
	case row.status != pgdb.BrowserLeaseStatusActive && row.status != pgdb.BrowserLeaseStatusDegraded:
		eligible = false
		reason = "lease status is " + row.status
	case expired:
		eligible = false
		reason = "lease is expired"
	case !storage:
		eligible = false
		reason = "engine does not support storage-state checkpoints"
	case !live:
		eligible = false
		reason = "engine does not support live control"
	case active != nil && active.State != pgdb.BrowserTakeoverPaused:
		eligible = false
		if active.Operator != actor {
			reason = "lease is held by another operator"
		} else {
			reason = "lease is already in takeover state " + active.State
		}
	case active != nil && active.Operator != actor:
		eligible = false
		reason = "lease is held by another operator"
	}
	latest := 0
	if stack := s.m.browserSessionStackOf(); stack != nil && stack.mgr != nil {
		if st, held := stack.mgr.Status(row.id); held {
			latest = st.LatestCheckpoint
		}
	}
	lease := map[string]any{
		"id": row.id, "task_id": row.taskID, "engine": row.engine, "status": row.status,
		"profile_path": row.profilePath, "profile_slot": profileSlotFromPath(row.profilePath),
		"artifact_root": row.artifactRoot, "expires_at": row.expiresAt,
		"capabilities":      map[string]any{"storage_state": storage, "live_control": live},
		"takeover_eligible": eligible, "takeover_unavailable_reason": reason,
		"latest_checkpoint_seq": latest,
	}
	if row.intentID != nil {
		lease["intent_id"] = *row.intentID
	}
	if active != nil {
		lease["takeover"] = browserTakeoverView(active)
	} else {
		lease["takeover"] = nil
	}
	return lease
}

func profileSlotFromPath(path string) string {
	parts := strings.Split(strings.TrimSpace(path), "/")
	if len(parts) == 0 {
		return ""
	}
	return parts[len(parts)-1]
}

func writeBrowserTakeoverError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, pgdb.ErrBrowserTakeoverNotFound):
		writeErr(w, http.StatusNotFound, "browser lease or takeover not found")
	case errors.Is(err, pgdb.ErrBrowserTakeoverForbidden):
		writeErr(w, http.StatusForbidden, "browser lease is outside this task")
	case errors.Is(err, pgdb.ErrBrowserTakeoverConflict):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, pgdb.ErrBrowserTakeoverIneligible):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, pgdb.ErrBrowserTakeoverInvalid):
		writeErr(w, http.StatusBadRequest, err.Error())
	default:
		log.Printf("[browser-takeover] request failed: %v", err)
		writeErr(w, http.StatusServiceUnavailable, "browser takeover state is unavailable")
	}
}

func (s *Server) browserTakeoverList(w http.ResponseWriter, r *http.Request) {
	taskID, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	rows, err := s.browserTakeoverLeaseRows(r.Context(), taskID)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "browser leases are unavailable")
		return
	}
	active, err := s.m.pg.BrowserTakeovers().ListActiveForTask(r.Context(), taskID)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "browser takeover state is unavailable")
		return
	}
	byLease := map[int64]*pgdb.BrowserTakeover{}
	for i := range active {
		t := active[i]
		byLease[t.LeaseID] = &t
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		out = append(out, s.browserTakeoverLeaseView(row, byLease[row.id], browserTakeoverActor))
	}
	writeJSON(w, http.StatusOK, map[string]any{"leases": out})
}

func (s *Server) browserTakeoverGet(w http.ResponseWriter, r *http.Request) {
	taskID, leaseID, ok := browserTakeoverPathIDs(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid task or lease id")
		return
	}
	row, found, err := s.browserTakeoverRow(r.Context(), taskID, leaseID)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "browser lease lookup failed")
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, "browser lease not found")
		return
	}
	active, err := s.m.pg.BrowserTakeovers().ActiveForLease(r.Context(), leaseID)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "browser takeover state is unavailable")
		return
	}
	writeJSON(w, http.StatusOK, s.browserTakeoverLeaseView(row, active, browserTakeoverActor))
}

func (s *Server) browserTakeoverStartControlled(w http.ResponseWriter, r *http.Request) {
	s.browserTakeoverStart(w, r, pgdb.BrowserTakeoverControlled)
}

func (s *Server) browserTakeoverPause(w http.ResponseWriter, r *http.Request) {
	s.browserTakeoverStart(w, r, pgdb.BrowserTakeoverPaused)
}

func (s *Server) browserTakeoverStart(w http.ResponseWriter, r *http.Request, state string) {
	taskID, leaseID, ok := browserTakeoverPathIDs(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid task or lease id")
		return
	}
	rt := s.takeoverRuntime()
	lock := rt.leaseLock(leaseID)
	lock.Lock()
	defer lock.Unlock()
	row, found, err := s.browserTakeoverRow(r.Context(), taskID, leaseID)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "browser lease lookup failed")
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, "browser lease not found")
		return
	}
	storage, live := browserTakeoverEngineCaps(row.engine)
	if !storage || !live {
		message := "browser engine does not support storage-state checkpoints and live control"
		if !storage {
			message = "browser engine does not support storage-state checkpoints"
		}
		writeErr(w, http.StatusConflict, message)
		return
	}
	// Ensure the supervised session exists before granting view/control. This
	// also verifies the engine is actually live; failure leaves state untouched.
	if _, oerr := s.browserTakeoverOpenLive(r.Context(), leaseID); oerr != nil {
		log.Printf("[browser-takeover] open live lease=%d task=%d failed: %v", leaseID, taskID, oerr)
		writeErr(w, http.StatusConflict, "browser engine is not live")
		return
	}
	created, err := s.m.pg.BrowserTakeovers().Start(r.Context(), leaseID, taskID, browserTakeoverActor, state, browserTakeoverIdleTimeout, browserTakeoverMaxDuration)
	if err != nil {
		writeBrowserTakeoverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"takeover": browserTakeoverView(created), "lease": s.browserTakeoverLeaseView(row, created, browserTakeoverActor)})
}

func (s *Server) browserTakeoverRelease(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ResumeAgent bool `json:"resume_agent"`
		CloseLease  bool `json:"close_lease"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, "invalid body")
			return
		}
	}
	s.browserTakeoverReleaseFlowWithClose(w, r, body.ResumeAgent, false, body.CloseLease)
}

func (s *Server) browserTakeoverResume(w http.ResponseWriter, r *http.Request) {
	s.browserTakeoverReleaseFlow(w, r, true, false)
}

func (s *Server) browserTakeoverRecover(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Action string `json:"action"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	switch strings.ToLower(strings.TrimSpace(body.Action)) {
	case "release":
		s.browserTakeoverReleaseFlow(w, r, false, true)
	case "resume", "release_and_resume":
		s.browserTakeoverReleaseFlow(w, r, true, true)
	default:
		writeErr(w, http.StatusBadRequest, "recover action must be release, resume, or release_and_resume")
	}
}

func (s *Server) browserTakeoverReleaseFlow(w http.ResponseWriter, r *http.Request, resumeAgent, recovery bool) {
	s.browserTakeoverReleaseFlowWithClose(w, r, resumeAgent, recovery, false)
}

func (s *Server) browserTakeoverReleaseFlowWithClose(w http.ResponseWriter, r *http.Request, resumeAgent, recovery, closeLease bool) {
	taskID, leaseID, ok := browserTakeoverPathIDs(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid task or lease id")
		return
	}
	res, status, err := s.browserTakeoverReleaseLocked(r.Context(), taskID, leaseID, browserTakeoverActor, browserTakeoverActor, resumeAgent, recovery, "operator_release", closeLease)
	if err != nil {
		writeBrowserTakeoverError(w, err)
		return
	}
	writeJSON(w, status, res)
}

func browserTakeoverSafeError(err error) string {
	if err == nil {
		return ""
	}
	// Checkpoint errors are already typed; do not persist arbitrary error text
	// that might carry target URLs or credentials.
	if errors.Is(err, browser.ErrStorageStateUnsupported) {
		return "engine does not support storage-state checkpoints"
	}
	if errors.Is(err, browser.ErrStorageStateUnavailable) {
		return "checkpoint needs a navigated page"
	}
	return "checkpoint capture or verification failed"
}

// browserTakeoverReleaseLocked performs BeginRelease -> checkpoint -> FinishRelease.
// ownerOperator is the takeover row owner; actor is recorded in audit (system
// for timeout/disconnect/expiry). resumeAgent selects released vs paused on
// checkpoint success. Recovery allows interrupted/blocked rows.
func (s *Server) browserTakeoverReleaseLocked(ctx context.Context, taskID, leaseID int64, ownerOperator, actor string, resumeAgent, recovery bool, reason string, closeLease bool) (map[string]any, int, error) {
	rt := s.takeoverRuntime()
	lock := rt.leaseLock(leaseID)
	lock.Lock()
	defer lock.Unlock()
	row, found, err := s.browserTakeoverRow(ctx, taskID, leaseID)
	if err != nil {
		return nil, 0, err
	}
	if !found {
		return nil, 0, fmt.Errorf("%w: lease %d", pgdb.ErrBrowserTakeoverNotFound, leaseID)
	}
	active, err := s.m.pg.BrowserTakeovers().ActiveForLease(ctx, leaseID)
	if err != nil {
		return nil, 0, err
	}
	if active == nil {
		return nil, 0, fmt.Errorf("%w: no active takeover for lease %d", pgdb.ErrBrowserTakeoverNotFound, leaseID)
	}
	if active.Operator != ownerOperator {
		return nil, 0, fmt.Errorf("%w: lease is held by another operator", pgdb.ErrBrowserTakeoverConflict)
	}
	switch active.State {
	case pgdb.BrowserTakeoverPaused, pgdb.BrowserTakeoverControlled:
	case pgdb.BrowserTakeoverInterrupted, pgdb.BrowserTakeoverBlocked:
		if !recovery && actor == ownerOperator {
			return nil, 0, fmt.Errorf("%w: takeover state %s requires explicit recovery", pgdb.ErrBrowserTakeoverConflict, active.State)
		}
	default:
		return nil, 0, fmt.Errorf("%w: cannot release from %s", pgdb.ErrBrowserTakeoverConflict, active.State)
	}
	begin, err := s.m.pg.BrowserTakeovers().BeginReleaseAs(ctx, leaseID, taskID, ownerOperator, actor, reason)
	if err != nil {
		return nil, 0, err
	}
	stack := s.m.browserSessionStackOf()
	var seq int
	var cerr error
	rt.mu.Lock()
	testCheckpoint := rt.testCheckpoint
	rt.mu.Unlock()
	meta := browser.CheckpointMeta{TakeoverID: begin.ID, Operator: ownerOperator}
	if testCheckpoint != nil {
		seq, cerr = testCheckpoint(ctx, leaseID, meta)
	} else if stack == nil || stack.mgr == nil {
		cerr = errors.New("browser manager unavailable")
	} else {
		seq, cerr = stack.mgr.CheckpointWithMeta(ctx, leaseID, meta)
		if cerr != nil {
			// A recovery after restart may have no open session yet. Try to
			// reopen/restore from the newest checkpoint once, then checkpoint.
			if _, oerr := stack.openSession(ctx, leaseID, browserSessionLeaseOwner); oerr == nil {
				seq, cerr = stack.mgr.CheckpointWithMeta(ctx, leaseID, meta)
			}
		}
	}
	if cerr != nil {
		endReason := "checkpoint_failed"
		blocked, ferr := s.m.pg.BrowserTakeovers().FinishRelease(ctx, begin.ID, actor, false, 0, browserTakeoverSafeError(cerr), endReason, pgdb.BrowserTakeoverPaused)
		if ferr != nil {
			return nil, 0, ferr
		}
		return map[string]any{
			"takeover": browserTakeoverView(blocked), "lease": s.browserTakeoverLeaseView(row, blocked, ownerOperator),
			"checkpoint_status": blocked.CheckpointStatus, "checkpoint_error": blocked.CheckpointError,
			"agent_active": false, "error": "checkpoint capture or verification failed",
		}, http.StatusConflict, nil
	}
	target := pgdb.BrowserTakeoverPaused
	endReason := "operator_release"
	if resumeAgent || closeLease {
		target = pgdb.BrowserTakeoverReleased
		endReason = "operator_resume"
	}
	if reason == "idle_timeout" || reason == "max_duration" || reason == "disconnect" || reason == "lease_expired" || reason == "lease_closed" || closeLease {
		if closeLease {
			endReason = "lease_closed"
		} else {
			endReason = reason
		}
	}
	if closeLease {
		// The operator explicitly closed the lease after the checkpoint was
		// verified. Stop the engine and release the lease before marking the
		// handoff released; any close failure stays fail-closed (blocked).
		closeErr := error(nil)
		if stack == nil {
			closeErr = errors.New("browser session stack unavailable")
		} else if cerr := stack.closeSession(ctx, leaseID); cerr != nil {
			closeErr = cerr
		}
		if closeErr == nil {
			if rerr := s.m.pg.BrowserLeases().Release(leaseID, browserSessionLeaseOwner); rerr != nil {
				closeErr = rerr
			} else {
				s.takeoverRuntime().forgetLease(leaseID)
			}
		}
		if closeErr != nil {
			blocked, ferr := s.m.pg.BrowserTakeovers().FinishRelease(ctx, begin.ID, actor, false, 0, "lease close failed after checkpoint", "lease_close_failed", pgdb.BrowserTakeoverPaused)
			if ferr != nil {
				return nil, 0, ferr
			}
			return map[string]any{
				"takeover": browserTakeoverView(blocked), "lease": s.browserTakeoverLeaseView(row, blocked, ownerOperator),
				"checkpoint_status": blocked.CheckpointStatus, "checkpoint_error": blocked.CheckpointError,
				"agent_active": false, "error": "lease close failed after checkpoint",
			}, http.StatusConflict, nil
		}
	}
	finished, err := s.m.pg.BrowserTakeovers().FinishRelease(ctx, begin.ID, actor, true, seq, "", endReason, target)
	if err != nil {
		return nil, 0, err
	}
	expired := row.expiresAt != nil && !row.expiresAt.After(time.Now())
	agentActive := target == pgdb.BrowserTakeoverReleased && !closeLease && !pgdb.BrowserLeaseStatusTerminal(row.status) && !expired
	if agentActive {
		// Handing control back to the agent starts a fresh idle grace period;
		// otherwise an operator pause would make the lease look long-idle the
		// instant it resumes.
		s.takeoverRuntime().touchLease(leaseID)
	}
	return map[string]any{
		"takeover": browserTakeoverView(finished), "lease": s.browserTakeoverLeaseView(row, finished, ownerOperator),
		"checkpoint_seq": seq, "checkpoint_status": finished.CheckpointStatus,
		"agent_active": agentActive,
	}, http.StatusOK, nil
}

func (s *Server) browserTakeoverEvents(w http.ResponseWriter, r *http.Request) {
	taskID, leaseID, ok := browserTakeoverPathIDs(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid task or lease id")
		return
	}
	if _, found, err := s.browserTakeoverRow(r.Context(), taskID, leaseID); err != nil {
		writeErr(w, http.StatusServiceUnavailable, "browser lease lookup failed")
		return
	} else if !found {
		writeErr(w, http.StatusNotFound, "browser lease not found")
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	events, err := s.m.pg.BrowserTakeovers().Events(r.Context(), taskID, leaseID, limit)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "browser takeover events are unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

// browserTakeoverActionMetadata builds the only audit metadata allowed for a
// control action. Raw text and secret values are never included.
func browserTakeoverActionMetadata(action browser.ControlAction) json.RawMessage {
	m := map[string]any{"action": action.Kind}
	switch action.Kind {
	case "click":
		m["x"] = action.X
		m["y"] = action.Y
		if action.Button != "" {
			m["button"] = action.Button
		}
	case "type":
		m["length"] = utf8.RuneCountInString(action.Text)
	case "key":
		// Key names are non-secret control identifiers; raw typed text is not a key.
		m["key_name"] = action.Key
	case "scroll":
		m["dx"] = action.DX
		m["dy"] = action.DY
	case "navigate":
		if u, err := url.Parse(action.URL); err == nil && u.Host != "" {
			safe := *u
			safe.RawQuery = ""
			safe.Fragment = ""
			safe.User = nil
			m["url"] = safe.String()
		}
	}
	b, _ := json.Marshal(m)
	return b
}

func browserTakeoverActionAllowedByScope(ctx context.Context, gate browser.NavigationGate, action browser.ControlAction) (bool, string) {
	if action.Kind != "navigate" {
		return true, ""
	}
	target, err := url.Parse(strings.TrimSpace(action.URL))
	if err != nil || target.Host == "" {
		return false, "invalid_url"
	}
	decision, err := gate.Check(ctx, target, browser.KindNavigation)
	if err != nil {
		return false, "gate_unavailable"
	}
	if decision.Outcome == browser.OutcomeOutOfScope {
		return false, "out_of_scope"
	}
	if !decision.Allowed {
		return false, "navigation_refused"
	}
	return true, ""
}

func (s *Server) browserTakeoverSweep(ctx context.Context) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	active, err := s.m.pg.BrowserTakeovers().ListActive(ctx)
	if err != nil {
		return
	}
	now := time.Now()
	for i := range active {
		t := active[i]
		if t.State != pgdb.BrowserTakeoverPaused && t.State != pgdb.BrowserTakeoverControlled {
			continue
		}
		reason := ""
		if !now.Before(t.MaxDeadlineAt) {
			reason = "max_duration"
		} else if !now.Before(t.IdleDeadlineAt) {
			reason = "idle_timeout"
		}
		if reason == "" {
			row, found, rerr := s.browserTakeoverRow(ctx, t.TaskID, t.LeaseID)
			if rerr == nil && found && (pgdb.BrowserLeaseStatusTerminal(row.status) || (row.expiresAt != nil && !row.expiresAt.After(now))) {
				reason = "lease_expired"
			}
		}
		if reason == "" {
			continue
		}
		s.browserTakeoverAutoRelease(ctx, t.TaskID, t.LeaseID, t.Operator, reason)
	}
}

func (s *Server) browserTakeoverAutoRelease(ctx context.Context, taskID, leaseID int64, owner, reason string) {
	// Auto-release is checkpoint-gated and never resumes the agent on
	// timeout/disconnect/engine failure: it leaves operator_paused or blocked,
	// both of which keep agent actions refused. Lease expiry/close ends the
	// handoff row as released, while the lease's own terminal/expired state
	// still blocks the agent.
	if active, aerr := s.m.pg.BrowserTakeovers().ActiveForLease(ctx, leaseID); aerr == nil && active != nil {
		event := reason
		switch reason {
		case "idle_timeout", "max_duration":
			event = "timeout"
		case "disconnect":
			event = "disconnected"
		case "engine_failure":
			event = "engine_failure"
		}
		_ = s.m.pg.BrowserTakeovers().AppendEvent(ctx, active.ID, "system", event, active.State, active.State, reason, "triggered", json.RawMessage(`{}`))
	}
	resume := reason == "lease_expired" || reason == "lease_closed"
	_, _, err := s.browserTakeoverReleaseLocked(ctx, taskID, leaseID, owner, "system", resume, false, reason, false)
	if err != nil && !errors.Is(err, pgdb.ErrBrowserTakeoverNotFound) && !errors.Is(err, pgdb.ErrBrowserTakeoverConflict) {
		log.Printf("[browser-takeover] auto-release task=%d lease=%d reason=%s failed: %v", taskID, leaseID, reason, err)
	}
}

func (s *Server) browserTakeoverWatchdog(ctx context.Context) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	t := time.NewTicker(browserTakeoverWatchInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.browserTakeoverSweep(ctx)
		}
	}
}
