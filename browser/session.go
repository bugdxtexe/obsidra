// The session Manager is the resumable-session layer over the supervisor:
// it reattaches a live supervised session when one exists, restarts from the
// newest checkpoint when one does not, keeps checkpointed storage state under
// the lease's protected artifact root after navigation batches and on a
// timer, and performs the restart recovery: reading the crash-custody
// sidecar, sweeping the orphaned process group the crashed supervisor left
// behind, and honestly reporting what was reattached, what was resumed from
// and what was swept. The manager never writes lease status: crash honesty
// is the supervisor's job, and resume honesty is the recovery report.
package browser

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"obsidra/db"
)

var (
	ErrManagerConfig           = errors.New("browser manager: manager is not wired to a lease store and supervisor")
	ErrManagerLeaseTerminal    = errors.New("browser manager: lease is terminal and holds no sessions")
	ErrManagerOpenInProgress   = errors.New("browser manager: another open of this lease is in progress")
	ErrManagerSessionNotOpen   = errors.New("browser manager: lease holds no open session")
	ErrManagerCheckpoint       = errors.New("browser manager: reading or writing a checkpoint failed")
	ErrManagerCheckpointImport = errors.New("browser manager: restoring a checkpoint failed")
)

// LeaseStore is the narrow lease-store surface the manager consumes:
// owner-checked lease reads. The concrete *db.BrowserLeaseStore satisfies
// it, and tests substitute an in-memory store, so resumable sessions never
// need a database. The manager deliberately has no status method: it never
// writes lease status, so no manager output can reach the lease rows at all.
type LeaseStore interface {
	Recover(id int64, owner string) (db.BrowserLease, error)
}

var _ LeaseStore = (*db.BrowserLeaseStore)(nil)

// ManagerOptions tunes automatic checkpointing. Zero values are honest: a
// CheckpointInterval of zero disables the timer (explicit Checkpoint calls
// still work), and a CheckpointEveryNavigations of zero or less checkpoints
// after every successful navigation, the smallest possible batch.
type ManagerOptions struct {
	// CheckpointInterval is the periodic checkpoint cadence while a session
	// is open.
	CheckpointInterval time.Duration
	// CheckpointEveryNavigations is the navigation batch size: one
	// checkpoint after that many successful navigations.
	CheckpointEveryNavigations int
	// CheckpointRetention is how many newest checkpoint files to keep per
	// lease (IN-27). Zero or less selects defaultCheckpointRetention. Older
	// checkpoints are pruned on every write, so a long session cannot fill
	// the shared data volume one file per navigation.
	CheckpointRetention int
	// CheckpointURLAllowed optionally applies the task's navigation scope
	// policy to the page URL recorded in a checkpoint before restore navigates
	// there. Nil keeps the http(s)-only validation (used by unit tests).
	CheckpointURLAllowed func(db.BrowserLease, string) bool
}

// defaultCheckpointRetention bounds checkpoint files per lease when
// ManagerOptions.CheckpointRetention is unset.
const defaultCheckpointRetention = 10

// DefaultManagerOptions is the safe default: a checkpoint after every
// navigation and no timer (the server wiring sets the cadence it wants).
func DefaultManagerOptions() ManagerOptions {
	return ManagerOptions{CheckpointEveryNavigations: 1}
}

// RecoveryReport is the honest outcome of one Recover call.
type RecoveryReport struct {
	// Reattached is true when a live supervised session was handed back and
	// nothing was restarted or swept.
	Reattached bool `json:"reattached"`
	// ResumedFrom is the checkpoint sequence the restarted session resumed
	// from; zero means a fresh start (no checkpoints existed, or none were
	// readable, or the engine cannot import storage state).
	ResumedFrom int `json:"resumed_from"`
	// OrphansSwept is how many orphaned processes the sweep confirmed
	// terminated, from the process group the crashed supervisor left behind.
	OrphansSwept int `json:"orphans_swept"`
}

// SessionStatus is the honest, secret-free view of one lease's session as
// the manager holds it.
type SessionStatus struct {
	LeaseID int64 `json:"lease_id"`
	// Live reports whether the supervised engine is alive right now.
	Live bool `json:"live"`
	PID  int  `json:"pid"`
	// ResumedFrom is the checkpoint this session generation resumed from;
	// zero means it started fresh.
	ResumedFrom int `json:"resumed_from"`
	// LatestCheckpoint is the newest sequence this manager wrote or resumed
	// from for the lease.
	LatestCheckpoint int `json:"latest_checkpoint"`
	// Note records honest observations: skipped unreadable checkpoints,
	// automatic checkpoints disabled for an incapable engine, or the last
	// automatic checkpoint failure.
	Note string `json:"note,omitempty"`
}

// Checkpoint file layout: <ArtifactRoot>/checkpoints/<seq>.json.
const (
	checkpointDirName = "checkpoints"
	// checkpointVersion is the current checkpoint envelope schema version.
	// Version 2 adds optional page URL and operator/takeover provenance; the
	// reader still accepts version 1 files.
	checkpointVersion = 2
)

// checkpointEnvelope is one checkpoint on disk: provenance plus the storage
// state the backend exported, carried verbatim so every field a backend
// supports (cookies, localStorage, sessionStorage where served) round-trips
// without this layer inventing or dropping state. It never carries session
// secrets or account data; the account linkage stays the lease's AccountID
// reference.
type checkpointEnvelope struct {
	Version      int             `json:"version"`
	LeaseID      int64           `json:"lease_id"`
	TaskID       int64           `json:"task_id"`
	Engine       string          `json:"engine"`
	Seq          int             `json:"seq"`
	CreatedAt    time.Time       `json:"created_at"`
	StorageState json.RawMessage `json:"storage_state"`
	// PageURL is the current page at capture time (optional; v2+). Restore
	// navigates here only after validating an allowed http(s) URL.
	PageURL string `json:"page_url,omitempty"`
	// TakeoverID/Operator identify an operator takeover-originated checkpoint.
	TakeoverID int64  `json:"takeover_id,omitempty"`
	Operator   string `json:"operator,omitempty"`
}

// CheckpointMeta optionally tags a checkpoint with operator takeover
// provenance and an explicit page URL. Zero values preserve legacy behavior.
type CheckpointMeta struct {
	PageURL    string
	TakeoverID int64
	Operator   string
}

// Manager opens resumable sessions per lease.
type Manager struct {
	store LeaseStore
	sup   *Supervisor
	opts  ManagerOptions

	// mu guards the two maps only; it is never held across a launch, a
	// storage-state call or file IO.
	mu      sync.Mutex
	opens   map[int64]*managedSession
	opening map[int64]bool
}

// NewManager builds a manager with the default options; use
// NewManagerWithOptions to configure automatic checkpointing.
func NewManager(store LeaseStore, sup *Supervisor) *Manager {
	return NewManagerWithOptions(store, sup, DefaultManagerOptions())
}

// NewManagerWithOptions builds a manager over one supervisor. Both are
// captured at construction; options apply to every session the manager
// opens.
func NewManagerWithOptions(store LeaseStore, sup *Supervisor, opts ManagerOptions) *Manager {
	if opts.CheckpointEveryNavigations <= 0 {
		opts.CheckpointEveryNavigations = 1
	}
	if opts.CheckpointRetention <= 0 {
		opts.CheckpointRetention = defaultCheckpointRetention
	}
	return &Manager{
		store:   store,
		sup:     sup,
		opts:    opts,
		opens:   map[int64]*managedSession{},
		opening: map[int64]bool{},
	}
}

// beginOpen performs the shared entry checks of OpenSession and Recover: the
// owner-checked lease read, the refusal of leases a human ended, reattachment
// of a live session, and the per-lease opening guard that closes the
// double-open window. When reattach is non-nil the caller returns it
// directly; otherwise release must run once the restart path has finished,
// on success or failure, so a later open can proceed.
func (m *Manager) beginOpen(leaseID int64, owner string) (lease db.BrowserLease, reattach *managedSession, release func(), err error) {
	if m.store == nil || m.sup == nil {
		return db.BrowserLease{}, nil, nil, ErrManagerConfig
	}
	lease, err = m.store.Recover(leaseID, owner)
	if err != nil {
		return db.BrowserLease{}, nil, nil, err
	}
	// Expired and released leases ended by policy or by a human; a crashed
	// (failed) lease is exactly what restart-from-checkpoint is for, so it
	// stays openable while its row keeps recording the honest failure.
	if lease.Status == db.BrowserLeaseStatusExpired || lease.Status == db.BrowserLeaseStatusReleased {
		return db.BrowserLease{}, nil, nil, fmt.Errorf("%w: lease %d is %s", ErrManagerLeaseTerminal, leaseID, lease.Status)
	}

	m.mu.Lock()
	if entry, held := m.opens[leaseID]; held && m.entryLive(entry) {
		m.mu.Unlock()
		return lease, entry, nil, nil
	}
	if m.opening[leaseID] {
		m.mu.Unlock()
		return db.BrowserLease{}, nil, nil, fmt.Errorf("%w: lease %d", ErrManagerOpenInProgress, leaseID)
	}
	m.opening[leaseID] = true
	m.mu.Unlock()

	release = func() {
		m.mu.Lock()
		delete(m.opening, leaseID)
		m.mu.Unlock()
	}
	return lease, nil, release, nil
}

// entryLive reports whether the entry's supervised session is alive: Done
// still open, and the supervisor reporting a live or restarting engine. A
// dead-but-unreaped session (no watchdog, no reap yet) is not live, so the
// next open restarts honestly instead of handing back a corpse.
func (m *Manager) entryLive(entry *managedSession) bool {
	select {
	case <-entry.inner.Done():
		return false
	default:
	}
	reports, err := m.sup.Health(context.Background())
	if err != nil {
		// Cannot tell: assume live rather than risk a second engine.
		return true
	}
	for _, report := range reports {
		if report.LeaseID == entry.lease.ID {
			// A session inside a supervised restart keeps its handle; the
			// engine comes back on its own.
			return report.Alive || report.State == SuperviseStateRestarting
		}
	}
	return false
}

// supervisorHoldsLease reports whether the supervisor currently tracks a
// live or restarting session for the lease that this manager did not open
// (a direct Launch bypassing the manager).
func (m *Manager) supervisorHoldsLease(leaseID int64) bool {
	reports, err := m.sup.Health(context.Background())
	if err != nil {
		return false
	}
	for _, report := range reports {
		if report.LeaseID == leaseID {
			return report.Alive || report.State == SuperviseStateRestarting
		}
	}
	return false
}

// OpenSession returns the lease's live session, reattaching the one the
// manager already holds when it is alive. Otherwise it restarts: any orphan
// the crashed supervisor left behind is swept first (a stale sidecar never
// survives a new launch, because that launch would overwrite the orphan's
// only custody record), then a fresh supervised engine starts and imports
// the newest readable checkpoint before the session is handed back, with
// the resume reported honestly through Status. Concurrent opens of one lease
// are exclusive: one winner, the others fail with the typed in-progress
// error, and the supervisor's held check is the backstop behind the
// manager's guard.
func (m *Manager) OpenSession(ctx context.Context, leaseID int64, owner string) (LiveSession, error) {
	lease, reattach, release, err := m.beginOpen(leaseID, owner)
	if err != nil {
		return nil, err
	}
	if reattach != nil {
		return reattach, nil
	}
	defer release()
	if _, err := m.sweepCustody(lease); err != nil {
		return nil, err
	}
	return m.launchAndRestore(ctx, lease)
}

// Recover is the restart-recovery entry point after a supervisor crash. It
// reattaches a live session when one exists; otherwise it reads the
// crash-custody sidecar, sweeps the orphaned process group best-effort, and
// honestly restarts from the newest checkpoint.
func (m *Manager) Recover(ctx context.Context, leaseID int64, owner string) (RecoveryReport, error) {
	var report RecoveryReport
	lease, reattach, release, err := m.beginOpen(leaseID, owner)
	if err != nil {
		return report, err
	}
	if reattach != nil {
		report.Reattached = true
		return report, nil
	}
	defer release()

	report.OrphansSwept, err = m.sweepCustody(lease)
	if err != nil {
		return report, err
	}

	entry, err := m.launchAndRestore(ctx, lease)
	if err != nil {
		return report, err
	}
	entry.mu.Lock()
	report.ResumedFrom = entry.resumedFrom
	entry.mu.Unlock()
	return report, nil
}

// sweepCustody is the shared crash-custody step of both restart paths: it
// must run before any new engine is launched for the lease, because a launch
// writes a fresh supervisor.json and would otherwise overwrite the orphaned
// group's only custody record, leaving a silent zombie no later recovery can
// enumerate. A session the supervisor still tracks is not an orphan, whoever
// launched it: sweeping its group would kill a live engine, so the sweep is
// skipped and the launch that follows refuses honestly with the supervisor's
// typed held error. Without a custody record there is nothing to sweep. A
// record that cannot be parsed, or one describing another lease, fails
// closed: starting a second engine beside an unknown orphan is never honest.
func (m *Manager) sweepCustody(lease db.BrowserLease) (int, error) {
	if m.supervisorHoldsLease(lease.ID) {
		return 0, nil
	}
	sidecar, err := ReadSupervisorSidecar(lease.ArtifactRoot)
	switch {
	case err == nil:
		if sidecar.LeaseID != lease.ID {
			return 0, fmt.Errorf("%w: the sidecar describes lease %d, not %d", ErrSidecarInvalid, sidecar.LeaseID, lease.ID)
		}
		return sweepOrphanedGroup(sidecar.PGID, sidecar.PID, processIdentity{Start: sidecar.ProcStart, Exe: sidecar.ProcExe}), nil
	case errors.Is(err, ErrSidecarMissing):
		return 0, nil
	default:
		return 0, err
	}
}

// launchAndRestore starts a fresh supervised engine for the lease and
// restores the newest readable checkpoint into it before the session is
// published. A lease whose checkpoint cannot be restored as asked never
// ships as if it had: the engine it started is torn down and the typed error
// surfaces.
func (m *Manager) launchAndRestore(ctx context.Context, lease db.BrowserLease) (*managedSession, error) {
	// Collect what death left behind so the launch is not refused by the
	// supervisor's held check for a session that is already terminal; Reap
	// is the supervisor's own sweep, and its errors are superseded by the
	// typed Launch error when they matter.
	_ = m.sup.Reap(ctx)

	inner, err := m.sup.Launch(ctx, lease)
	if err != nil {
		return nil, err
	}
	entry := &managedSession{
		m:         m,
		lease:     lease,
		inner:     inner,
		opts:      m.opts,
		timerStop: make(chan struct{}),
	}

	resumed, note, err := m.restoreCheckpoint(ctx, entry)
	if err != nil {
		_ = inner.Close(ctx)
		return nil, err
	}
	entry.mu.Lock()
	entry.resumedFrom, entry.latestSeq, entry.note = resumed, resumed, note
	entry.mu.Unlock()

	m.mu.Lock()
	if old, held := m.opens[lease.ID]; held {
		// A dead entry being replaced: stop its timer before it is dropped.
		old.stopTimer()
	}
	m.opens[lease.ID] = entry
	m.mu.Unlock()
	entry.startTimer()
	return entry, nil
}

// restoreCheckpoint imports the newest readable checkpoint into a freshly
// launched session. Corrupt, truncated or foreign-provenance checkpoints
// (LeaseID/TaskID/Engine not matching this lease) are rejected and skipped
// with a warning note and the previous valid one is used; with no readable
// checkpoint the session starts fresh, honestly reported as sequence zero.
// An engine that cannot import storage state while a checkpoint exists fails
// typed: that case is never silently skipped.
func (m *Manager) restoreCheckpoint(ctx context.Context, entry *managedSession) (seq int, note string, err error) {
	seq, envelope, skipped, err := newestCheckpointEnvelope(entry.lease.ArtifactRoot, checkpointProvenance{
		LeaseID: entry.lease.ID,
		TaskID:  entry.lease.TaskID,
		Engine:  entry.lease.Engine,
	})
	if err != nil {
		return 0, "", err
	}
	switch {
	case seq == 0 && len(skipped) == 0:
		// No checkpoints at all: a fresh start, reported as zero.
		return 0, "", nil
	case seq == 0:
		return 0, fmt.Sprintf("skipped unreadable checkpoint(s) %v; no readable checkpoint remains, started fresh", skipped), nil
	}
	if caps := entry.inner.Capabilities(); !caps.StorageState {
		return 0, "", fmt.Errorf("%w: checkpoint %d exists but engine %q cannot import storage state",
			ErrStorageStateUnsupported, seq, entry.lease.Engine)
	}
	if err := entry.inner.SetStorageState(ctx, envelope.StorageState); err != nil {
		return 0, "", fmt.Errorf("%w: checkpoint %d: %w", ErrManagerCheckpointImport, seq, err)
	}
	if pageURL := strings.TrimSpace(envelope.PageURL); pageURL != "" {
		u, perr := url.Parse(pageURL)
		if perr != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
			return 0, "", fmt.Errorf("%w: checkpoint %d has an invalid page URL", ErrManagerCheckpointImport, seq)
		}
		if m.opts.CheckpointURLAllowed != nil && !m.opts.CheckpointURLAllowed(entry.lease, pageURL) {
			return 0, "", fmt.Errorf("%w: checkpoint %d page URL is outside the task scope", ErrManagerCheckpointImport, seq)
		}
		if nerr := entry.inner.Navigate(ctx, pageURL); nerr != nil {
			return 0, "", fmt.Errorf("%w: checkpoint %d page restore: %v", ErrManagerCheckpointImport, seq, nerr)
		}
	}
	if len(skipped) > 0 {
		return seq, fmt.Sprintf("skipped unreadable checkpoint(s) %v; resumed from checkpoint %d", skipped, seq), nil
	}
	return seq, "", nil
}

// Checkpoint exports the session's storage state into the next checkpoint
// file under the lease's artifact root and returns the sequence it wrote.
// The sequence is monotonic per lease (derived from what is on disk, so it
// survives manager restarts), the file is 0600 inside a 0700 directory, and
// an engine without storage-state support fails with the typed unsupported
// error instead of writing a checkpoint that pretends to hold state.
func (m *Manager) Checkpoint(ctx context.Context, leaseID int64) (int, error) {
	return m.CheckpointWithMeta(ctx, leaseID, CheckpointMeta{})
}

// CheckpointWithMeta captures a checkpoint with optional operator takeover
// provenance and page URL. It uses the same protected writer and retention as
// Checkpoint.
func (m *Manager) CheckpointWithMeta(ctx context.Context, leaseID int64, meta CheckpointMeta) (int, error) {
	m.mu.Lock()
	entry, held := m.opens[leaseID]
	m.mu.Unlock()
	if !held {
		return 0, fmt.Errorf("%w: lease %d", ErrManagerSessionNotOpen, leaseID)
	}
	return m.takeCheckpointWithMeta(ctx, entry, meta)
}

// takeCheckpoint is the one checkpoint writer, shared by explicit calls,
// navigation batches and the timer. ckptMu serializes checkpoints per lease
// and makes the on-disk sequence allocation race-free.
func (m *Manager) takeCheckpoint(ctx context.Context, entry *managedSession) (int, error) {
	return m.takeCheckpointWithMeta(ctx, entry, CheckpointMeta{})
}

func (m *Manager) takeCheckpointWithMeta(ctx context.Context, entry *managedSession, meta CheckpointMeta) (int, error) {
	entry.ckptMu.Lock()
	defer entry.ckptMu.Unlock()

	if !m.entryLive(entry) {
		return 0, fmt.Errorf("%w: lease %d has no live engine to checkpoint", ErrSupervisorSessionUnavailable, entry.lease.ID)
	}
	if caps := entry.inner.Capabilities(); !caps.StorageState {
		return 0, ErrStorageStateUnsupported
	}
	state, err := entry.inner.StorageState(ctx)
	if err != nil {
		return 0, err
	}
	// The backend's payload must be storage-state JSON: a checkpoint that
	// cannot be restored later is worse than no checkpoint.
	if _, err := parseStorageState(state); err != nil {
		return 0, err
	}
	seq, err := nextCheckpointSeq(entry.lease.ArtifactRoot)
	if err != nil {
		return 0, err
	}
	pageURL := strings.TrimSpace(meta.PageURL)
	if pageURL == "" {
		if lc, ok := entry.inner.(LiveController); ok {
			if info, ierr := lc.PageInfo(ctx); ierr == nil {
				pageURL = strings.TrimSpace(info.URL)
			}
		}
	}
	envelope := checkpointEnvelope{
		Version:      checkpointVersion,
		LeaseID:      entry.lease.ID,
		TaskID:       entry.lease.TaskID,
		Engine:       entry.lease.Engine,
		Seq:          seq,
		CreatedAt:    time.Now().UTC(),
		StorageState: json.RawMessage(state),
		PageURL:      pageURL,
		TakeoverID:   meta.TakeoverID,
		Operator:     strings.TrimSpace(meta.Operator),
	}
	if err := writeCheckpointFile(entry.lease.ArtifactRoot, envelope); err != nil {
		return 0, err
	}
	// IN-27: prune oldest checkpoints beyond retention on every write, so
	// per-navigation checkpointing cannot grow the artifact root unbounded.
	// A prune failure surfaces as this checkpoint's error (the file just
	// written is valid and still sequences the next write); the next
	// checkpoint retries the prune.
	if err := pruneCheckpoints(entry.lease.ArtifactRoot, entry.opts.CheckpointRetention); err != nil {
		return seq, err
	}
	entry.mu.Lock()
	entry.latestSeq = seq
	entry.mu.Unlock()
	return seq, nil
}

// Status reports the honest state of one lease's session. The second return
// is false when the manager holds no entry for the lease.
func (m *Manager) Status(leaseID int64) (SessionStatus, bool) {
	m.mu.Lock()
	entry, held := m.opens[leaseID]
	m.mu.Unlock()
	if !held {
		return SessionStatus{LeaseID: leaseID}, false
	}
	entry.mu.Lock()
	status := SessionStatus{
		LeaseID:          leaseID,
		ResumedFrom:      entry.resumedFrom,
		LatestCheckpoint: entry.latestSeq,
		Note:             entry.note,
	}
	entry.mu.Unlock()
	status.PID = entry.inner.PID()
	status.Live = m.entryLive(entry)
	return status, true
}

// dropSession removes the entry for a closed session so the next open
// restarts (and imports the checkpoint) instead of reattaching a corpse.
func (m *Manager) dropSession(leaseID int64, entry *managedSession) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if current, held := m.opens[leaseID]; held && current == entry {
		delete(m.opens, leaseID)
	}
	entry.stopTimer()
}

// --- managed session wrapper ----------------------------------------------

// managedSession is the LiveSession the manager hands out: every call
// delegates to the supervised session, successful navigation batches trigger
// a checkpoint, and Close also releases the manager's hold on the lease so
// the next open is a fresh generation. It adds no secrets to any surface.
type managedSession struct {
	m     *Manager
	lease db.BrowserLease
	inner LiveSession
	opts  ManagerOptions

	// ckptMu serializes checkpoint writes and sequence allocation.
	ckptMu sync.Mutex

	mu          sync.Mutex
	resumedFrom int
	latestSeq   int
	note        string
	navSince    int
	autoOff     bool

	timerStop chan struct{}
	timerOnce sync.Once
}

var _ LiveSession = (*managedSession)(nil)

func (ms *managedSession) PID() int                   { return ms.inner.PID() }
func (ms *managedSession) Done() <-chan struct{}      { return ms.inner.Done() }
func (ms *managedSession) Capabilities() Capabilities { return ms.inner.Capabilities() }

// ConfiguredUA forwards the supervised session's wire user agent so the
// identity audit can prove the wire leg through the manager's wrapper too.
func (ms *managedSession) ConfiguredUA() string {
	if provider, ok := ms.inner.(ConfiguredSessionUA); ok {
		return provider.ConfiguredUA()
	}
	return ""
}
func (ms *managedSession) Evaluate(ctx context.Context, expr string) (json.RawMessage, error) {
	return ms.inner.Evaluate(ctx, expr)
}
func (ms *managedSession) Screenshot(ctx context.Context, opts ScreenshotOptions) (Artifact, error) {
	return ms.inner.Screenshot(ctx, opts)
}
func (ms *managedSession) StorageState(ctx context.Context) ([]byte, error) {
	return ms.inner.StorageState(ctx)
}
func (ms *managedSession) SetStorageState(ctx context.Context, state []byte) error {
	return ms.inner.SetStorageState(ctx, state)
}

func (ms *managedSession) CaptureFrame(ctx context.Context) (Frame, error) {
	if lc, ok := ms.inner.(LiveController); ok {
		return lc.CaptureFrame(ctx)
	}
	return Frame{}, ErrLiveControlUnsupported
}

func (ms *managedSession) Control(ctx context.Context, action ControlAction) error {
	if lc, ok := ms.inner.(LiveController); ok {
		return lc.Control(ctx, action)
	}
	return ErrLiveControlUnsupported
}

func (ms *managedSession) PageInfo(ctx context.Context) (PageInfo, error) {
	if lc, ok := ms.inner.(LiveController); ok {
		return lc.PageInfo(ctx)
	}
	return PageInfo{}, ErrLiveControlUnsupported
}

// Navigate delegates to the supervised session and, once a navigation batch
// is complete, takes a checkpoint. The navigation itself succeeded, so a
// checkpoint failure is recorded in the status note rather than reported as
// a navigation failure; an unsupported engine switches its automatic
// checkpoints off with an honest note.
func (ms *managedSession) Navigate(ctx context.Context, target string) error {
	if err := ms.inner.Navigate(ctx, target); err != nil {
		return err
	}
	ms.mu.Lock()
	ms.navSince++
	due := !ms.autoOff && ms.navSince >= ms.opts.CheckpointEveryNavigations
	ms.mu.Unlock()
	if !due {
		return nil
	}
	if _, err := ms.m.takeCheckpoint(ctx, ms); err != nil {
		ms.recordCheckpointFailure(err)
	}
	ms.mu.Lock()
	ms.navSince = 0
	ms.mu.Unlock()
	return nil
}

// Close closes the supervised session, stops the checkpoint timer and
// releases the manager's hold on the lease.
func (ms *managedSession) Close(ctx context.Context) error {
	ms.stopTimer()
	err := ms.inner.Close(ctx)
	ms.m.dropSession(ms.lease.ID, ms)
	return err
}

// recordCheckpointFailure keeps automatic checkpoint honesty observable: the
// status note carries the last failure, and an unsupported engine disables
// further automatic attempts instead of failing on every navigation.
func (ms *managedSession) recordCheckpointFailure(err error) {
	ms.mu.Lock()
	defer ms.mu.Unlock()
	if errors.Is(err, ErrStorageStateUnsupported) {
		ms.autoOff = true
		ms.note = "automatic checkpoints disabled: " + err.Error()
		return
	}
	ms.note = "last automatic checkpoint failed: " + err.Error()
}

// startTimer runs the periodic checkpoint while the session is open. It
// stops on Close, when the engine dies (Done), and once an engine turns out
// to be storage-state incapable.
func (ms *managedSession) startTimer() {
	if ms.opts.CheckpointInterval <= 0 {
		return
	}
	go func() {
		ticker := time.NewTicker(ms.opts.CheckpointInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ms.timerStop:
				return
			case <-ms.inner.Done():
				return
			case <-ticker.C:
			}
			ms.mu.Lock()
			off := ms.autoOff
			ms.mu.Unlock()
			if off {
				return
			}
			// A timer checkpoint owns its context: it must outlive any
			// caller request that happens to be in flight.
			if _, err := ms.m.takeCheckpoint(context.Background(), ms); err != nil {
				ms.recordCheckpointFailure(err)
				if errors.Is(err, ErrStorageStateUnsupported) {
					return
				}
			}
		}
	}()
}

func (ms *managedSession) stopTimer() {
	ms.timerOnce.Do(func() { close(ms.timerStop) })
}

// --- checkpoint files -----------------------------------------------------

func checkpointDirPath(root string) string {
	return filepath.Join(root, checkpointDirName)
}

// checkpointSequences lists the checkpoint sequences on disk in ascending
// order. A missing directory is an empty list, not an error.
func checkpointSequences(root string) ([]int, error) {
	entries, err := os.ReadDir(checkpointDirPath(root))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: read checkpoint directory: %v", ErrManagerCheckpoint, err)
	}
	seqs := []int{}
	for _, entry := range entries {
		name := strings.TrimSuffix(entry.Name(), ".json")
		if name == entry.Name() {
			continue
		}
		seq, err := strconv.Atoi(name)
		if err != nil {
			continue
		}
		seqs = append(seqs, seq)
	}
	sort.Ints(seqs)
	return seqs, nil
}

// pruneCheckpoints deletes the oldest checkpoint files beyond the newest
// keep (IN-27). A keep of zero or less means the default retention, never
// "delete everything" — the just-written newest checkpoint always survives.
func pruneCheckpoints(root string, keep int) error {
	if keep <= 0 {
		keep = defaultCheckpointRetention
	}
	seqs, err := checkpointSequences(root)
	if err != nil {
		return err
	}
	for len(seqs) > keep {
		path := filepath.Join(checkpointDirPath(root), strconv.Itoa(seqs[0])+".json")
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("%w: prune checkpoint %d: %v", ErrManagerCheckpoint, seqs[0], err)
		}
		seqs = seqs[1:]
	}
	return nil
}

// nextCheckpointSeq derives the next sequence from what is on disk, so it is
// monotonic per lease across manager restarts. Corrupt files keep their
// number: nothing is overwritten.
func nextCheckpointSeq(root string) (int, error) {
	seqs, err := checkpointSequences(root)
	if err != nil {
		return 0, err
	}
	next := 1
	if len(seqs) > 0 && seqs[len(seqs)-1]+1 > next {
		next = seqs[len(seqs)-1] + 1
	}
	return next, nil
}

// checkpointProvenance is the lease identity a checkpoint must match before
// its storage state may be imported. A checkpoint copied from another lease,
// task or engine is never restored into this session.
type checkpointProvenance struct {
	LeaseID int64
	TaskID  int64
	Engine  string
}

// readCheckpointFile loads and validates one checkpoint: the envelope must
// decode, carry the current version, match its file name, belong to the
// expected lease/task/engine and hold valid storage-state JSON. Anything else
// is unreadable and rejected by the caller.
func readCheckpointFile(root string, seq int, expected ...checkpointProvenance) (checkpointEnvelope, error) {
	// Production callers always pass exactly one expected provenance; the
	// variadic shape keeps historical two-argument direct readers compiling.
	if len(expected) > 1 {
		return checkpointEnvelope{}, fmt.Errorf("%w: checkpoint %d has ambiguous expected provenance", ErrManagerCheckpoint, seq)
	}
	var want checkpointProvenance
	if len(expected) == 1 {
		want = expected[0]
		if want.LeaseID <= 0 || want.TaskID <= 0 || strings.TrimSpace(want.Engine) == "" {
			return checkpointEnvelope{}, fmt.Errorf("%w: checkpoint %d provenance is incomplete", ErrManagerCheckpoint, seq)
		}
	}
	path := filepath.Join(checkpointDirPath(root), strconv.Itoa(seq)+".json")
	raw, err := os.ReadFile(path)
	if err != nil {
		return checkpointEnvelope{}, fmt.Errorf("%w: read checkpoint %d: %v", ErrManagerCheckpoint, seq, err)
	}
	var envelope checkpointEnvelope
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return checkpointEnvelope{}, fmt.Errorf("%w: checkpoint %d is not valid JSON: %v", ErrManagerCheckpoint, seq, err)
	}
	if envelope.Version != 1 && envelope.Version != checkpointVersion {
		return checkpointEnvelope{}, fmt.Errorf("%w: checkpoint %d has unsupported version %d",
			ErrManagerCheckpoint, seq, envelope.Version)
	}
	if envelope.Seq != seq {
		return checkpointEnvelope{}, fmt.Errorf("%w: checkpoint file %d carries sequence %d",
			ErrManagerCheckpoint, seq, envelope.Seq)
	}
	if len(expected) == 1 {
		if envelope.LeaseID != want.LeaseID {
			return checkpointEnvelope{}, fmt.Errorf("%w: checkpoint %d belongs to lease %d, not %d",
				ErrManagerCheckpoint, seq, envelope.LeaseID, want.LeaseID)
		}
		if envelope.TaskID != want.TaskID {
			return checkpointEnvelope{}, fmt.Errorf("%w: checkpoint %d belongs to task %d, not %d",
				ErrManagerCheckpoint, seq, envelope.TaskID, want.TaskID)
		}
		if envelope.Engine != want.Engine {
			return checkpointEnvelope{}, fmt.Errorf("%w: checkpoint %d belongs to engine %q, not %q",
				ErrManagerCheckpoint, seq, envelope.Engine, want.Engine)
		}
	}
	if _, err := parseStorageState(envelope.StorageState); err != nil {
		return checkpointEnvelope{}, fmt.Errorf("%w: checkpoint %d storage state: %v", ErrManagerCheckpoint, seq, err)
	}
	return envelope, nil
}

// newestCheckpoint walks the checkpoint sequences from newest to oldest and
// returns the first readable one whose provenance matches want, recording
// the sequences it rejected or skipped.
func newestCheckpointEnvelope(root string, expected ...checkpointProvenance) (seq int, envelope checkpointEnvelope, skipped []int, err error) {
	seqs, err := checkpointSequences(root)
	if err != nil {
		return 0, checkpointEnvelope{}, nil, err
	}
	for i := len(seqs) - 1; i >= 0; i-- {
		env, readErr := readCheckpointFile(root, seqs[i], expected...)
		if readErr != nil {
			skipped = append(skipped, seqs[i])
			continue
		}
		return env.Seq, env, skipped, nil
	}
	return 0, checkpointEnvelope{}, skipped, nil
}

func newestCheckpoint(root string, expected ...checkpointProvenance) (seq int, state []byte, skipped []int, err error) {
	seq, env, skipped, err := newestCheckpointEnvelope(root, expected...)
	if err != nil {
		return 0, nil, skipped, err
	}
	return seq, env.StorageState, skipped, nil
}

// writeCheckpointFile stores one checkpoint atomically (a 0600 temporary
// renamed into place, so a crash mid-write never leaves a truncated
// checkpoint under the final name) inside a 0700 checkpoints directory under
// a 0700 artifact root, matching the custody sidecar's conventions.
func writeCheckpointFile(root string, envelope checkpointEnvelope) error {
	if root == "" {
		return fmt.Errorf("%w: empty artifact root", ErrManagerCheckpoint)
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return fmt.Errorf("%w: %v", ErrManagerCheckpoint, err)
	}
	if err := os.Chmod(root, 0o700); err != nil {
		return fmt.Errorf("%w: %v", ErrManagerCheckpoint, err)
	}
	dir := checkpointDirPath(root)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("%w: %v", ErrManagerCheckpoint, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("%w: %v", ErrManagerCheckpoint, err)
	}
	data, err := json.Marshal(envelope)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrManagerCheckpoint, err)
	}
	path := filepath.Join(dir, strconv.Itoa(envelope.Seq)+".json")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("%w: %v", ErrManagerCheckpoint, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("%w: %v", ErrManagerCheckpoint, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("%w: %v", ErrManagerCheckpoint, err)
	}
	return nil
}

// --- restart recovery sweep ----------------------------------------------

// sweepOrphanedGroup kills the local process group a crashed supervisor left
// behind, using the same group-signal mechanism as the local launcher's
// Kill, and returns how many members it confirmed swept. Best-effort by
// design: a group that is already gone sweeps nothing, and when the process
// table cannot be enumerated the sweep falls back to the recorded engine
// pid. Docker-launched engines have no host process group (pgid zero); their
// containers are swept by the launcher wiring that owns them.
func sweepOrphanedGroup(pgid, enginePID int, recorded processIdentity) int {
	// A pgid of 0 or 1 is not a group we could have created: signalling -1 is
	// "every process this uid may signal", and pid 1 is the init/reaper. The
	// server's own group is equally off limits - we would kill ourselves.
	if pgid <= 0 || pgid == 1 || pgid == syscall.Getpgrp() {
		return 0
	}
	members, err := processGroupMembers(pgid)
	if err != nil {
		members = nil
		if enginePID > 0 && processAlive(enginePID) {
			members = []int{enginePID}
		}
	}
	aliveBefore := []int{}
	for _, pid := range members {
		if processAlive(pid) {
			aliveBefore = append(aliveBefore, pid)
		}
	}
	if len(aliveBefore) == 0 {
		return 0
	}
	// Identity gate: the recorded leader must still be OUR process. A stale
	// record whose number now belongs to something else sweeps nothing, and a
	// record that never carried an identity (older sidecar) is never trusted.
	if recorded.Start == "" || !processAlive(pgid) {
		return 0
	}
	current, ok := processIdentityOf(pgid)
	if !ok || current.Start != recorded.Start {
		return 0
	}
	// One signal reaches the engine and every descendant it spawned; a group
	// that vanished between enumeration and the signal is not an error.
	_ = syscall.Kill(-pgid, syscall.SIGKILL)
	swept := 0
	for _, pid := range aliveBefore {
		if processGoneWithin(pid, 5*time.Second) {
			swept++
		}
	}
	return swept
}

// processTableList runs the system listing that enumerates pid/pgid pairs.
// It is a variable so tests can inject transient failures: under load the
// fork the listing needs can genuinely be refused for a moment, which is
// exactly when sweeps happen.
var processTableList = func() ([]byte, error) {
	return exec.Command("ps", "-e", "-o", "pid=,pgid=").Output()
}

// processGroupMembers lists the pids of one process group through the
// system's process table, the portable way to enumerate a group this
// process does not own. Transient listing failures are retried; a listing
// that never succeeds is an honest error, and callers fall back.
func processGroupMembers(pgid int) ([]int, error) {
	var lastErr error
	for attempt := 1; attempt <= 3; attempt++ {
		if attempt > 1 {
			time.Sleep(50 * time.Millisecond)
		}
		out, err := processTableList()
		if err != nil {
			lastErr = fmt.Errorf("browser manager: enumerate process group %d (attempt %d): %w", pgid, attempt, err)
			continue
		}
		members := []int{}
		for _, line := range strings.Split(string(out), "\n") {
			fields := strings.Fields(line)
			if len(fields) != 2 {
				continue
			}
			pid, pidErr := strconv.Atoi(fields[0])
			group, groupErr := strconv.Atoi(fields[1])
			if pidErr != nil || groupErr != nil || group != pgid {
				continue
			}
			members = append(members, pid)
		}
		sort.Ints(members)
		return members, nil
	}
	return nil, lastErr
}

// processAlive reports whether a pid is present in the process table. A
// permission failure still proves presence.
// processIdentity is what makes a pid an identity rather than a lottery
// ticket: the process START TIME. A pid (or a whole process-group id) is
// reused after a reboot or a container recreation, so signalling a recorded
// pgid without checking this can kill an unrelated process.
//
// Only the start time is enforced. The executable name is recorded for
// diagnostics but cannot be an identity: a process legitimately changes its
// comm by exec'ing (`sh -c "sleep 120"` reports "sh" and then "sleep" for the
// same pid and start time), so gating on it would refuse to sweep our own
// orphans.
type processIdentity struct {
	Start string // ps lstart, e.g. "Thu Nov 20 01:23:45 2026"
	Exe   string // basename of the executable, for diagnostics only
}

// processIdentityOf reports the identity of one live pid. A pid that is gone,
// a process table that cannot be read, or an unparsable row yields ok=false:
// callers treat "cannot identify" as "not ours" and refuse to signal.
var processIdentityOf = func(pid int) (processIdentity, bool) {
	if pid <= 0 {
		return processIdentity{}, false
	}
	out, err := exec.Command("ps", "-o", "lstart=,comm=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return processIdentity{}, false
	}
	fields := strings.Fields(strings.TrimSpace(string(out)))
	// lstart is five fields (Day Mon DD HH:MM:SS YYYY), comm is the rest.
	if len(fields) < 6 {
		return processIdentity{}, false
	}
	start := strings.Join(fields[:5], " ")
	exe := filepath.Base(strings.Join(fields[5:], " "))
	return processIdentity{Start: start, Exe: exe}, true
}

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	// A ZOMBIE still answers kill(pid, 0): it is dead but not yet reaped. Callers use
	// this to confirm a sweep, so counting a zombie as alive reports "still running" for
	// a process that exited. Probe first so the state check (a /proc read on Linux, a ps
	// spawn on macOS) only runs for a process that answered the probe.
	err := syscall.Kill(pid, 0)
	if err != nil && !errors.Is(err, syscall.EPERM) {
		return false
	}
	if zombie, known := processIsZombie(pid); known && zombie {
		return false
	}
	return true
}

// processGoneWithin waits for a pid to leave the process table: dead group
// members are reaped by their reaper (the system reaper for orphans), so
// absence is the honest confirmation of the sweep.
func processGoneWithin(pid int, within time.Duration) bool {
	deadline := time.Now().Add(within)
	for {
		if !processAlive(pid) {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// processState runs the system's process-state listing. A variable so a test can inject
// a state and, like processTableList, so the shell-out is visible in one place.
var processState = func(pid int) (string, error) {
	out, err := exec.Command("ps", "-o", "stat=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// processIsZombie reports whether pid has exited but not been reaped. known is false when
// no authoritative state can be read, so the caller falls back to the kill probe.
//
// /proc is the fast path, but it does not exist on macOS - and there kill(pid, 0) answers
// "alive" for a zombie, which broke every caller that uses processAlive to CONFIRM a
// change (a swept group, a dead engine) and made liveness assertions unable to see a
// killed process. `ps -o stat=` reports the Z state on both platforms.
func processIsZombie(pid int) (zombie, known bool) {
	if raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat"); err == nil {
		// "<pid> (<comm>) <state> ..." - comm may contain spaces and parentheses, so the
		// state is the first field after the LAST ')'.
		if closing := bytes.LastIndexByte(raw, ')'); closing >= 0 && closing+2 < len(raw) {
			return raw[closing+2] == 'Z', true
		}
	}
	state, err := processState(pid)
	if err != nil || state == "" {
		return false, false
	}
	// ps prints e.g. "Z", "Z+", "S+"; only the leading state character is meaningful.
	return state[0] == 'Z', true
}
