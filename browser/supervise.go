// The supervisor owns the crash custody of every browser lease it launches:
// the engine process group, the watchdog that restarts it within a bounded
// budget, the 0600 supervisor.json sidecar under the lease's artifact root,
// and the honest lease statuses (degraded on a crash it survived, failed once
// the restart budget is gone). Session bearers exist in RAM and in that one
// sidecar file, nowhere else.
package browser

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"obsidra/db"
	"obsidra/requestpolicy"
)

var (
	ErrSupervisorShutdown           = errors.New("browser supervisor: supervisor is shut down")
	ErrSupervisorUnknownEngine      = errors.New("browser supervisor: engine is not registered")
	ErrSupervisorNotLaunchable      = errors.New("browser supervisor: backend does not expose a process launch plan")
	ErrSupervisorLeaseHeld          = errors.New("browser supervisor: lease already holds a supervised session")
	ErrSupervisorLaunchFailed       = errors.New("browser supervisor: launching the engine failed")
	ErrSupervisorSessionUnavailable = errors.New("browser supervisor: session has no live engine process")
	ErrSidecarWrite                 = errors.New("browser supervisor: writing the crash custody sidecar failed")
	ErrSidecarMissing               = errors.New("browser supervisor: crash custody sidecar is missing")
	ErrSidecarInvalid               = errors.New("browser supervisor: crash custody sidecar is not valid")
)

// LeaseStatusStore is the narrow lease-store surface the supervisor consumes:
// recording honest status transitions. The concrete *db.BrowserLeaseStore
// satisfies it, and tests substitute an in-memory recorder, so supervising
// real processes never needs a database.
type LeaseStatusStore interface {
	SetStatus(id int64, status, detail string) error
}

var _ LeaseStatusStore = (*db.BrowserLeaseStore)(nil)

// SuperviseOptions bounds supervision. Zero values are honest: a
// WatchdogInterval of 0 disables the periodic watchdog (Reap and Shutdown
// still collect dead groups), MaxRestarts 0 makes the first death terminal,
// and BackoffBase 0 restarts without waiting.
type SuperviseOptions struct {
	WatchdogInterval time.Duration
	MaxRestarts      int
	BackoffBase      time.Duration
	// CaptureProxy is the egress proxy an engine must use when the lease's
	// proxy policy is "capture-proxy" (the server's recording proxy). Nil
	// leaves such a lease without a proxy rather than inventing one.
	CaptureProxy *url.URL
	// CaptureProxyFor overrides CaptureProxy per lease task; nil falls back to it.
	CaptureProxyFor func(taskID int64) *url.URL
	// EngineEndpoint derives the control endpoint for one launched engine from
	// its lease and launch spec (the spec carries the engine port). It is what
	// gives every lease its own endpoint. Nil falls back to whatever endpoint
	// the registered backend was constructed with.
	EngineEndpoint func(lease db.BrowserLease, spec LaunchSpec) string
	// UAFor resolves the user-agent policy for a lease. Nil uses the common
	// assessment policy.
	UAFor func(lease db.BrowserLease) string
	// AllowPrivateNetwork decides whether one lease may reach private
	// networks (explicitly authorized lab targets only). Nil denies.
	AllowPrivateNetwork func(lease db.BrowserLease) bool
}

// LiveSession is one supervised browser session: the backend session plus
// the process it runs on. PID is the current engine process, which changes
// after a supervised restart. Done is closed exactly once the session is
// terminal: the restart budget was exhausted (failed) or the session was
// closed or shut down; it stays open across in-budget restarts.
type LiveSession interface {
	Session
	PID() int
	Done() <-chan struct{}
}

// Supervised session states reported by Health.
const (
	SuperviseStateLive       = "live"
	SuperviseStateRestarting = "restarting"
	SuperviseStateFailed     = "failed"
	SuperviseStateClosed     = "closed"
)

// SupervisorSidecarFile is the crash-custody file name under the lease's
// artifact root. It is the only on-disk surface allowed to carry session
// bearers, and it is excluded from archives: no schema column can hold it.
const SupervisorSidecarFile = "supervisor.json"

// supervisorSidecarVersion is the current sidecar schema version.
const supervisorSidecarVersion = 1

// maxRestartBackoff caps the exponential restart backoff so a crashing
// engine cannot park a lease in a restart loop with unbounded waits.
const maxRestartBackoff = 30 * time.Second

// HealthReport is the honest per-lease supervision state. It never carries
// session secrets.
type HealthReport struct {
	LeaseID  int64  `json:"lease_id"`
	Engine   string `json:"engine"`
	PID      int    `json:"pid"`
	Alive    bool   `json:"alive"`
	Restarts int    `json:"restarts"`
	State    string `json:"state"`
	Detail   string `json:"detail,omitempty"`
}

// LaunchPlanner is implemented by backends whose engine process the
// supervisor starts. Backends for externally managed engines (an already
// seeded MCP server) do not implement it, and Launch refuses them honestly
// instead of guessing a command line.
type LaunchPlanner interface {
	LaunchPlan(cfg SessionConfig) LaunchSpec
}

// Supervisor launches and watches one engine process per lease.
type Supervisor struct {
	store    LeaseStatusStore
	backends map[string]Backend
	opts     SuperviseOptions
	launcher Launcher

	mu       sync.Mutex
	leases   map[int64]*supervisedSession
	shutdown bool

	ctx         context.Context
	cancel      context.CancelFunc
	shutdownDo  sync.Once
	shutdownErr error
}

// NewSupervisor builds a supervisor over the registered backends using the
// local process launcher; UseLauncher swaps in another one (docker) before
// the first launch.
func NewSupervisor(store LeaseStatusStore, backends map[string]Backend, opts SuperviseOptions) *Supervisor {
	ctx, cancel := context.WithCancel(context.Background())
	return &Supervisor{
		store:    store,
		backends: backends,
		opts:     opts,
		launcher: NewLocalProcessLauncher(),
		leases:   map[int64]*supervisedSession{},
		ctx:      ctx,
		cancel:   cancel,
	}
}

// UseLauncher replaces the launcher used for future launches; sessions
// already launched keep the launcher they were started with.
func (s *Supervisor) UseLauncher(l Launcher) *Supervisor {
	if l == nil {
		return s
	}
	s.mu.Lock()
	s.launcher = l
	s.mu.Unlock()
	return s
}

func (s *Supervisor) setStatus(id int64, status, detail string) error {
	if s.store == nil {
		return errors.New("browser supervisor: no lease store configured")
	}
	return s.store.SetStatus(id, status, detail)
}

// leaseUserAgent resolves the identity policy for one lease: the configured
// resolver when present, otherwise the common assessment policy. A blank UA
// would let a headless engine announce exactly the identifying value the
// project's policy bans (HeadlessChrome), so it is never returned blank.
func (s *Supervisor) leaseUserAgent(lease db.BrowserLease) string {
	if s.opts.UAFor != nil {
		return s.opts.UAFor(lease)
	}
	return requestpolicy.ResolveAssessmentUserAgent("")
}

// Launch starts the engine process for one lease, writes the crash-custody
// sidecar, and hands back the live session. The lease keeps the status its
// owner recorded; the supervisor writes only degradation and failure
// transitions from process deaths.
func (s *Supervisor) Launch(ctx context.Context, lease db.BrowserLease) (LiveSession, error) {
	s.mu.Lock()
	if s.shutdown {
		s.mu.Unlock()
		return nil, ErrSupervisorShutdown
	}
	// Fast-path refusal only: the authoritative held check is the one at
	// the map insert below, after the planning work.
	if _, held := s.leases[lease.ID]; held {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: lease %d", ErrSupervisorLeaseHeld, lease.ID)
	}
	backend, registered := s.backends[lease.Engine]
	launcher := s.launcher
	s.mu.Unlock()

	if !registered {
		return nil, fmt.Errorf("%w: %q", ErrSupervisorUnknownEngine, lease.Engine)
	}
	planner, launchable := backend.(LaunchPlanner)
	if !launchable {
		return nil, fmt.Errorf("%w: engine %q", ErrSupervisorNotLaunchable, lease.Engine)
	}

	cdp, err := mintSessionBearer()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSupervisorLaunchFailed, err)
	}
	mcp, err := mintSessionBearer()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSupervisorLaunchFailed, err)
	}
	// The lease's own policy is translated once, here, so the engine and the
	// supervisor cannot disagree about identity, egress or reach: the planner
	// renders what this config says, and the backend applies the same values.
	cfg := SessionConfig{
		Lease:               lease,
		BearerCDP:           cdp,
		BearerMCP:           mcp,
		ProfilePath:         lease.ProfilePath,
		UA:                  s.leaseUserAgent(lease),
		AllowPrivateNetwork: s.opts.AllowPrivateNetwork != nil && s.opts.AllowPrivateNetwork(lease),
	}
	if lease.ProxyPolicy == "capture-proxy" {
		if s.opts.CaptureProxyFor != nil {
			cfg.Proxy = s.opts.CaptureProxyFor(lease.TaskID)
		}
		if cfg.Proxy == nil {
			cfg.Proxy = s.opts.CaptureProxy
		}
	}
	if err := validateSessionConfig(cfg, sessionConfigRequirements{}); err != nil {
		return nil, err
	}
	spec := planner.LaunchPlan(cfg)
	spec.LeaseID = lease.ID
	spec.Engine = lease.Engine
	// Per-lease endpoint: derived from the plan (which knows the engine port)
	// so two leases of the same engine never share one control endpoint.
	if s.opts.EngineEndpoint != nil {
		cfg.Endpoint = s.opts.EngineEndpoint(lease, spec)
	}

	ss := &supervisedSession{
		sup:          s,
		lease:        lease,
		backend:      backend,
		cfg:          cfg,
		spec:         spec,
		launcher:     launcher,
		state:        SuperviseStateLive,
		done:         make(chan struct{}),
		watchStopped: make(chan struct{}),
	}
	// Supervision bookkeeping is complete before the session is published:
	// cancel and watchStopped are initialized here and never written again,
	// so Shutdown may close the session the instant it appears in the map.
	watchCtx, cancel := context.WithCancel(s.ctx)
	ss.cancel = cancel
	go ss.watch(watchCtx, s.opts.WatchdogInterval)

	s.mu.Lock()
	if s.shutdown {
		s.mu.Unlock()
		ss.cancel()
		return nil, ErrSupervisorShutdown
	}
	// The authoritative held check: the fast check above ran before the
	// planning work, so a concurrent launch of the same lease may have
	// claimed it in between.
	if _, held := s.leases[lease.ID]; held {
		s.mu.Unlock()
		ss.cancel()
		return nil, fmt.Errorf("%w: lease %d", ErrSupervisorLeaseHeld, lease.ID)
	}
	s.leases[lease.ID] = ss
	s.mu.Unlock()

	proc, err := launcher.Start(ctx, spec)
	if err != nil {
		ss.cancel()
		s.unregister(lease.ID)
		return nil, fmt.Errorf("%w: %w", ErrSupervisorLaunchFailed, err)
	}
	// Shutdown may have closed the session while the engine was starting;
	// nothing it started may survive that.
	if ss.terminal() {
		_ = proc.Kill()
		ss.cancel()
		s.unregister(lease.ID)
		return nil, ErrSupervisorShutdown
	}
	// A launcher that had to discover its endpoint (a container published on an
	// ephemeral port) reports it here; the configured derivation wins when both
	// exist, so a shared-network deployment keeps its stable address.
	if discovered := strings.TrimSpace(proc.Endpoint()); discovered != "" && strings.TrimSpace(cfg.Endpoint) == "" {
		cfg.Endpoint = discovered
		// A published loopback port is dialled as 127.0.0.1:<port>, but the engine
		// validates Host against the name it advertises, so the handshake must
		// claim that name. A launcher that discovered the endpoint is the one
		// that knows it.
		if advertised := strings.TrimSpace(proc.AdvertisedHost()); advertised != "" {
			cfg.HostOverride = advertised
		}
		ss.cfg = cfg
	}
	ss.mu.Lock()
	ss.proc = proc
	ss.lastPID = proc.PID()
	ss.mu.Unlock()

	// Custody is mandatory: a lease whose crash record cannot be written
	// must not leave a running engine behind.
	if err := writeSupervisorSidecar(lease.ArtifactRoot, ss.sidecarFor(proc)); err != nil {
		_ = proc.Kill()
		ss.cancel()
		s.unregister(lease.ID)
		// Shutdown may have removed the artifacts while the record was being written. That
		// is the shutdown winning the race, not a lost custody record, and callers (and the
		// concurrent-shutdown test) distinguish the two.
		if ss.terminal() {
			return nil, ErrSupervisorShutdown
		}
		return nil, fmt.Errorf("%w: %v", ErrSidecarWrite, err)
	}
	if ss.terminal() {
		_ = proc.Kill()
		_ = removeSupervisorSidecar(lease.ArtifactRoot)
		ss.cancel()
		s.unregister(lease.ID)
		return nil, ErrSupervisorShutdown
	}

	session, err := backend.Start(ctx, cfg)
	if err != nil {
		_ = proc.Kill()
		ss.cancel()
		s.unregister(lease.ID)
		_ = removeSupervisorSidecar(lease.ArtifactRoot)
		return nil, fmt.Errorf("%w: %w", ErrSupervisorLaunchFailed, err)
	}
	if ss.terminal() {
		_ = proc.Kill()
		_ = session.Close(ctx)
		_ = removeSupervisorSidecar(lease.ArtifactRoot)
		ss.cancel()
		s.unregister(lease.ID)
		return nil, ErrSupervisorShutdown
	}
	ss.mu.Lock()
	ss.session = session
	ss.mu.Unlock()
	return ss, nil
}

func (s *Supervisor) unregister(leaseID int64) {
	s.mu.Lock()
	delete(s.leases, leaseID)
	s.mu.Unlock()
	releasePlaywrightPort(leaseID)
}

// Health reports every tracked lease honestly: live, restarting, failed or
// closed. Terminal sessions stay listed until Reap collects them, so a
// failure is observable before it is swept.
func (s *Supervisor) Health(ctx context.Context) ([]HealthReport, error) {
	s.mu.Lock()
	sessions := make([]*supervisedSession, 0, len(s.leases))
	for _, ss := range s.leases {
		sessions = append(sessions, ss)
	}
	s.mu.Unlock()

	reports := make([]HealthReport, 0, len(sessions))
	for _, ss := range sessions {
		ss.mu.Lock()
		proc := ss.proc
		report := HealthReport{
			LeaseID:  ss.lease.ID,
			Engine:   ss.lease.Engine,
			PID:      ss.lastPID,
			Restarts: ss.restarts,
			State:    ss.state,
			Detail:   ss.lastDetail,
		}
		ss.mu.Unlock()
		report.Alive = proc != nil && !proc.Exited()
		if report.Alive {
			report.PID = proc.PID()
		}
		reports = append(reports, report)
	}
	sort.Slice(reports, func(i, j int) bool { return reports[i].LeaseID < reports[j].LeaseID })
	return reports, nil
}

// Reap collects what death left behind: for every tracked session whose
// engine process has exited it closes the old control session, kills the
// remaining process group members (zombie descendants go with their parent)
// and reaps. Sessions the watchdog can still restart are left to it; a dead
// session with no restart budget fails its lease honestly. Terminal sessions
// are unregistered.
func (s *Supervisor) Reap(ctx context.Context) error {
	s.mu.Lock()
	sessions := make([]*supervisedSession, 0, len(s.leases))
	for _, ss := range s.leases {
		sessions = append(sessions, ss)
	}
	s.mu.Unlock()

	var errs []error
	for _, ss := range sessions {
		ss.mu.Lock()
		terminal := ss.state == SuperviseStateFailed || ss.state == SuperviseStateClosed
		proc := ss.proc
		watchdog := s.opts.WatchdogInterval > 0
		budget := ss.restarts < s.opts.MaxRestarts
		ss.mu.Unlock()

		switch {
		case terminal:
			s.unregister(ss.lease.ID)
		case proc == nil:
			// Restarting window; the watchdog owns this session.
			continue
		case !proc.Exited():
			continue
		default:
			if inner := ss.currentSession(); inner != nil {
				_ = inner.Close(ctx)
			}
			if err := proc.Kill(); err != nil {
				errs = append(errs, fmt.Errorf("lease %d: %w", ss.lease.ID, err))
			}
			deathDesc := "process exited"
			if waitErr := proc.Wait(); waitErr != nil {
				deathDesc = waitErr.Error()
			}
			ss.mu.Lock()
			ss.proc, ss.session = nil, nil
			ss.mu.Unlock()
			if watchdog && budget {
				continue
			}
			ss.fail(deathDesc)
			s.unregister(ss.lease.ID)
		}
	}
	return errors.Join(errs...)
}

// Shutdown stops every supervised session: watchdogs are cancelled, control
// sessions closed, and each engine process group is killed and reaped, which
// takes descendant processes (including Chromium helper children) and zombie
// group members with it. The supervisor refuses further launches.
// CloseLease closes the supervised session this process tracks for one lease.
// A lease this process does not track is a no-op, so a task teardown can call
// it unconditionally: no engine may outlive the task that owns it, because its
// profile holds that task's cookies and authenticated sessions.
func (s *Supervisor) CloseLease(ctx context.Context, leaseID int64) error {
	s.mu.Lock()
	ss, held := s.leases[leaseID]
	s.mu.Unlock()
	if !held || ss == nil {
		return nil
	}
	return ss.Close(ctx)
}

// Tracks reports whether this supervisor currently holds a session for the
// lease. A tracked session's close already stops its engine (and removes a
// docker container); only an untracked expired lease may have left a
// container behind from a crashed process.
func (s *Supervisor) Tracks(leaseID int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, held := s.leases[leaseID]
	return held
}

func (s *Supervisor) Shutdown(ctx context.Context) error {
	s.shutdownDo.Do(func() {
		s.mu.Lock()
		s.shutdown = true
		sessions := make([]*supervisedSession, 0, len(s.leases))
		for _, ss := range s.leases {
			sessions = append(sessions, ss)
		}
		s.cancel()
		s.mu.Unlock()

		var errs []error
		for _, ss := range sessions {
			if err := ss.close(ctx, SuperviseStateClosed); err != nil {
				errs = append(errs, fmt.Errorf("lease %d: %w", ss.lease.ID, err))
			}
		}
		s.shutdownErr = errors.Join(errs...)
	})
	return s.shutdownErr
}

// --- supervised session ---------------------------------------------------

// supervisedSession is one lease's engine under supervision. It implements
// LiveSession by delegating to the current backend session; the process is
// swapped in place on supervised restarts, so PID and the delegated session
// always belong to the same live engine.
type supervisedSession struct {
	sup      *Supervisor
	lease    db.BrowserLease
	backend  Backend
	cfg      SessionConfig
	spec     LaunchSpec
	launcher Launcher

	mu         sync.Mutex
	proc       LiveProcess
	session    Session
	restarts   int
	state      string
	lastDetail string
	lastPID    int

	cancel       context.CancelFunc
	done         chan struct{}
	doneOnce     sync.Once
	watchStopped chan struct{}
}

var _ LiveSession = (*supervisedSession)(nil)

func (ss *supervisedSession) PID() int {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	if ss.proc != nil {
		return ss.proc.PID()
	}
	return ss.lastPID
}

// Done is the terminal signal of the whole supervised session.
func (ss *supervisedSession) Done() <-chan struct{} { return ss.done }

func (ss *supervisedSession) terminal() bool {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return ss.state == SuperviseStateFailed || ss.state == SuperviseStateClosed
}

func (ss *supervisedSession) currentSession() Session {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return ss.session
}

func (ss *supervisedSession) liveSession() (Session, error) {
	if inner := ss.currentSession(); inner != nil {
		return inner, nil
	}
	return nil, ErrSupervisorSessionUnavailable
}

func (ss *supervisedSession) Capabilities() Capabilities {
	if inner := ss.currentSession(); inner != nil {
		return inner.Capabilities()
	}
	return Capabilities{}
}

// ConfiguredUA forwards the current backend session's wire user agent, so
// the identity audit can prove the wire leg of its invariant through the
// supervisor's wrapper (every backend session this package provides
// implements ConfiguredSessionUA; a session without one reports empty, which
// the audit records as an unconfigured wire agent rather than unavailable).
func (ss *supervisedSession) ConfiguredUA() string {
	if inner := ss.currentSession(); inner != nil {
		if provider, ok := inner.(ConfiguredSessionUA); ok {
			return provider.ConfiguredUA()
		}
	}
	return ""
}

func (ss *supervisedSession) Navigate(ctx context.Context, url string) error {
	inner, err := ss.liveSession()
	if err != nil {
		return err
	}
	return inner.Navigate(ctx, url)
}

func (ss *supervisedSession) Evaluate(ctx context.Context, expr string) (json.RawMessage, error) {
	inner, err := ss.liveSession()
	if err != nil {
		return nil, err
	}
	return inner.Evaluate(ctx, expr)
}

func (ss *supervisedSession) Screenshot(ctx context.Context, opts ScreenshotOptions) (Artifact, error) {
	inner, err := ss.liveSession()
	if err != nil {
		return Artifact{}, err
	}
	return inner.Screenshot(ctx, opts)
}

func (ss *supervisedSession) StorageState(ctx context.Context) ([]byte, error) {
	inner, err := ss.liveSession()
	if err != nil {
		return nil, err
	}
	return inner.StorageState(ctx)
}

func (ss *supervisedSession) SetStorageState(ctx context.Context, state []byte) error {
	inner, err := ss.liveSession()
	if err != nil {
		return err
	}
	return inner.SetStorageState(ctx, state)
}

func (ss *supervisedSession) CaptureFrame(ctx context.Context) (Frame, error) {
	inner, err := ss.liveSession()
	if err != nil {
		return Frame{}, err
	}
	if lc, ok := inner.(LiveController); ok {
		return lc.CaptureFrame(ctx)
	}
	return Frame{}, ErrLiveControlUnsupported
}

func (ss *supervisedSession) Control(ctx context.Context, action ControlAction) error {
	inner, err := ss.liveSession()
	if err != nil {
		return err
	}
	if lc, ok := inner.(LiveController); ok {
		return lc.Control(ctx, action)
	}
	return ErrLiveControlUnsupported
}

func (ss *supervisedSession) PageInfo(ctx context.Context) (PageInfo, error) {
	inner, err := ss.liveSession()
	if err != nil {
		return PageInfo{}, err
	}
	if lc, ok := inner.(LiveController); ok {
		return lc.PageInfo(ctx)
	}
	return PageInfo{}, ErrLiveControlUnsupported
}

// Close terminates this session and its whole process group, removes the
// crash-custody sidecar (no process is left to recover), and closes Done.
// The lease's status is its owner's decision, not the supervisor's.
func (ss *supervisedSession) Close(ctx context.Context) error {
	return ss.close(ctx, SuperviseStateClosed)
}

// close is the single teardown path for Close and Shutdown. Marking the
// session terminal first makes the watchdog abort before swapping in any
// process it may be relaunching; waiting for the watchdog to stop before the
// group kill closes that race completely.
func (ss *supervisedSession) close(ctx context.Context, state string) error {
	ss.mu.Lock()
	if ss.state == SuperviseStateFailed || ss.state == SuperviseStateClosed {
		ss.mu.Unlock()
		return nil
	}
	ss.state = state
	ss.mu.Unlock()

	ss.cancel()
	<-ss.watchStopped

	ss.mu.Lock()
	proc, inner := ss.proc, ss.session
	ss.proc, ss.session = nil, nil
	ss.mu.Unlock()

	var errs []error
	if inner != nil {
		if err := inner.Close(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if proc != nil {
		if err := proc.Kill(); err != nil {
			errs = append(errs, err)
		}
		_ = proc.Wait()
	}
	_ = removeSupervisorSidecar(ss.lease.ArtifactRoot)
	releasePlaywrightPort(ss.lease.ID)
	ss.doneOnce.Do(func() { close(ss.done) })
	return errors.Join(errs...)
}

// fail is the honest terminal failure: kill whatever is still running, tell
// the lease store why with fixed secret-free wording, drop the sidecar, and
// close Done. The session stays tracked until Reap unregisters it.
func (ss *supervisedSession) fail(reason string) {
	ss.mu.Lock()
	if ss.state == SuperviseStateFailed || ss.state == SuperviseStateClosed {
		ss.mu.Unlock()
		return
	}
	ss.state = SuperviseStateFailed
	proc := ss.proc
	ss.proc = nil
	pid := ss.lastPID
	ss.mu.Unlock()

	if proc != nil {
		_ = proc.Kill()
		_ = proc.Wait()
	}
	detail := fmt.Sprintf("engine %s process %d died: %s; restart budget of %d is exhausted; no live session",
		ss.lease.Engine, pid, reason, ss.sup.opts.MaxRestarts)
	if err := ss.sup.setStatus(ss.lease.ID, db.BrowserLeaseStatusFailed, detail); err != nil {
		detail = detail + "; recording the failure failed: " + err.Error()
	}
	_ = removeSupervisorSidecar(ss.lease.ArtifactRoot)
	ss.mu.Lock()
	ss.lastDetail = detail
	ss.mu.Unlock()
	ss.doneOnce.Do(func() { close(ss.done) })
}

// watch is the per-session watchdog: on every tick it checks whether the
// engine process exited and recovers from the death if so. The goroutine
// always runs and always closes watchStopped exactly once; a non-positive
// interval disables the periodic checks (Reap and Shutdown still collect
// dead groups), so close never waits on a watchdog that was never started.
func (ss *supervisedSession) watch(ctx context.Context, interval time.Duration) {
	defer close(ss.watchStopped)
	if interval <= 0 {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		ss.mu.Lock()
		state := ss.state
		proc := ss.proc
		ss.mu.Unlock()
		if state != SuperviseStateLive || proc == nil || !proc.Exited() {
			continue
		}
		ss.recoverFromDeath(ctx)
	}
}

// recoverFromDeath collects the dead engine, records the crash honestly as
// degraded, and restarts within the bounded budget with exponential backoff.
// Every attempt, successful or not, consumes budget, so a permanently broken
// engine lands in fail instead of a retry loop.
func (ss *supervisedSession) recoverFromDeath(ctx context.Context) {
	for {
		ss.mu.Lock()
		if ss.state == SuperviseStateFailed || ss.state == SuperviseStateClosed {
			ss.mu.Unlock()
			return
		}
		ss.state = SuperviseStateRestarting
		proc, inner := ss.proc, ss.session
		ss.proc, ss.session = nil, nil
		ss.mu.Unlock()

		pid := 0
		deathDesc := "process exited"
		if proc != nil {
			pid = proc.PID()
			// Kill sweeps the remaining group members and reaps; Wait then
			// reports the honest exit description.
			_ = proc.Kill()
			if waitErr := proc.Wait(); waitErr != nil {
				deathDesc = waitErr.Error()
			}
		}
		if inner != nil {
			_ = inner.Close(ctx)
		}

		ss.mu.Lock()
		if ss.state == SuperviseStateFailed || ss.state == SuperviseStateClosed {
			ss.mu.Unlock()
			return
		}
		if ss.restarts >= ss.sup.opts.MaxRestarts {
			ss.mu.Unlock()
			ss.fail(deathDesc)
			return
		}
		ss.restarts++
		restart := ss.restarts
		budget := ss.sup.opts.MaxRestarts
		ss.mu.Unlock()

		ss.sup.setStatus(ss.lease.ID, db.BrowserLeaseStatusDegraded, fmt.Sprintf(
			"engine %s process %d exited (%s); restarting within budget (restart %d of %d)",
			ss.lease.Engine, pid, deathDesc, restart, budget))
		ss.mu.Lock()
		ss.lastDetail = fmt.Sprintf("engine process %d exited (%s); restart %d of %d in progress", pid, deathDesc, restart, budget)
		ss.mu.Unlock()

		if backoff := restartBackoff(ss.sup.opts.BackoffBase, restart); backoff > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
		} else if ctx.Err() != nil {
			return
		}

		ss.mu.Lock()
		if ss.state == SuperviseStateFailed || ss.state == SuperviseStateClosed {
			ss.mu.Unlock()
			return
		}
		ss.mu.Unlock()

		newProc, err := ss.launcher.Start(ctx, ss.spec)
		if err != nil {
			ss.mu.Lock()
			ss.lastDetail = fmt.Sprintf("restart %d of %d failed: %v", restart, budget, err)
			ss.mu.Unlock()
			continue
		}
		// A restarted engine is a new process: a published container comes up on a
		// NEW ephemeral port, so the config must adopt the endpoint (and the Host
		// that endpoint requires) it was actually started on, exactly as the first
		// launch does. Without this the restarted session dials the dead port.
		restartCfg := ss.restartConfig(newProc)
		newSession, err := ss.backend.Start(ctx, restartCfg)
		if err != nil {
			_ = newProc.Kill()
			_ = newProc.Wait()
			ss.mu.Lock()
			ss.lastDetail = fmt.Sprintf("restart %d of %d: the engine refused the session: %v", restart, budget, err)
			ss.mu.Unlock()
			continue
		}

		ss.mu.Lock()
		if ss.state == SuperviseStateFailed || ss.state == SuperviseStateClosed {
			ss.mu.Unlock()
			_ = newProc.Kill()
			_ = newProc.Wait()
			return
		}
		ss.proc, ss.session = newProc, newSession
		ss.lastPID = newProc.PID()
		ss.state = SuperviseStateLive
		ss.mu.Unlock()

		// The sidecar must describe the process that is actually running;
		// losing custody of a live engine is a terminal condition.
		if err := writeSupervisorSidecar(ss.lease.ArtifactRoot, ss.sidecarFor(newProc)); err != nil {
			ss.fail(fmt.Sprintf("engine restarted but crash custody could not be recorded: %v", err))
			return
		}
		ss.mu.Lock()
		ss.lastDetail = fmt.Sprintf("engine restarted (restart %d of %d) after exit (%s)", restart, budget, deathDesc)
		ss.mu.Unlock()
		return
	}
}

// restartConfig returns the session config for a restarted engine: the original
// config with the endpoint (and Host) the new process actually came up on.
func (ss *supervisedSession) restartConfig(proc LiveProcess) SessionConfig {
	ss.mu.Lock()
	cfg := ss.cfg
	ss.mu.Unlock()
	if discovered := strings.TrimSpace(proc.Endpoint()); discovered != "" {
		cfg.Endpoint = discovered
		cfg.HostOverride = strings.TrimSpace(proc.AdvertisedHost())
	}
	return cfg
}

// sidecarFor renders the crash-custody record for the current process.
func (ss *supervisedSession) sidecarFor(proc LiveProcess) SupervisorSidecar {
	ss.mu.Lock()
	restarts := ss.restarts
	ss.mu.Unlock()
	identity, _ := processIdentityOf(proc.PID())
	return SupervisorSidecar{
		Version:   supervisorSidecarVersion,
		LeaseID:   ss.lease.ID,
		Engine:    ss.lease.Engine,
		Launcher:  ss.launcher.Name(),
		PID:       proc.PID(),
		PGID:      proc.PGID(),
		ProcStart: identity.Start,
		ProcExe:   identity.Exe,
		Spec:      ss.spec,
		BearerCDP: ss.cfg.BearerCDP,
		BearerMCP: ss.cfg.BearerMCP,
		Restarts:  restarts,
		UpdatedAt: time.Now().UTC(),
	}
}

// --- crash custody sidecar ------------------------------------------------

// SupervisorSidecar is the crash-custody record under the lease's artifact
// root: enough to sweep the orphaned process group and honestly restart the
// engine after a supervisor crash. It is the only artifact allowed to carry
// the session bearers.
type SupervisorSidecar struct {
	Version  int        `json:"version"`
	LeaseID  int64      `json:"lease_id"`
	Engine   string     `json:"engine"`
	Launcher string     `json:"launcher"`
	PID      int        `json:"pid"`
	PGID     int        `json:"pgid,omitempty"`
	Spec     LaunchSpec `json:"spec"`
	// ProcStart and ProcExe identify the recorded process group leader by its
	// start time and executable name. A pid/pgid alone is not an identity:
	// after a reboot or container recreation the same number belongs to an
	// unrelated process, and signalling it would kill a stranger. The sweep
	// only signals a group whose leader still matches these.
	ProcStart string    `json:"proc_start,omitempty"`
	ProcExe   string    `json:"proc_exe,omitempty"`
	BearerCDP string    `json:"bearer_cdp,omitempty"`
	BearerMCP string    `json:"bearer_mcp,omitempty"`
	Restarts  int       `json:"restarts"`
	UpdatedAt time.Time `json:"updated_at"`
}

// String renders the custody record without the bearers and without the
// spec environment, so no accidental formatting leaks a secret.
func (sc SupervisorSidecar) String() string {
	return fmt.Sprintf("SupervisorSidecar(lease=%d engine=%s launcher=%s pid=%d pgid=%d restarts=%d updated=%s)",
		sc.LeaseID, sc.Engine, sc.Launcher, sc.PID, sc.PGID, sc.Restarts, sc.UpdatedAt.Format(time.RFC3339)) + fmt.Sprintf(" proc=%s@%s", sc.ProcExe, sc.ProcStart)
}

// writeSupervisorSidecar stores the custody record atomically: a 0600
// temporary file renamed over the previous record, so a crash mid-write
// never leaves a truncated sidecar behind, under a 0700 artifact root.
func writeSupervisorSidecar(root string, sidecar SupervisorSidecar) error {
	if root == "" {
		return fmt.Errorf("%w: empty artifact root", ErrSidecarWrite)
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return fmt.Errorf("%w: %v", ErrSidecarWrite, err)
	}
	if err := os.Chmod(root, 0o700); err != nil {
		return fmt.Errorf("%w: %v", ErrSidecarWrite, err)
	}
	data, err := json.Marshal(sidecar)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrSidecarWrite, err)
	}
	path := filepath.Join(root, SupervisorSidecarFile)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("%w: %v", ErrSidecarWrite, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("%w: %v", ErrSidecarWrite, err)
	}
	// No chmod follows: the temp file was created 0600 and rename preserves its mode, so
	// a chmod here only added a window in which a concurrent shutdown could remove the
	// file and turn a benign race into a custody failure (it did: chmod .../supervisor.json:
	// no such file or directory, from TestSupervisorShutdownConcurrentWithLaunch...).
	return nil
}

// ReadSupervisorSidecar reads the crash-custody record for one lease
// artifact root; it is the entry point of restart recovery after a
// supervisor crash.
func ReadSupervisorSidecar(root string) (SupervisorSidecar, error) {
	data, err := os.ReadFile(filepath.Join(root, SupervisorSidecarFile))
	if errors.Is(err, os.ErrNotExist) {
		return SupervisorSidecar{}, ErrSidecarMissing
	}
	if err != nil {
		return SupervisorSidecar{}, fmt.Errorf("%w: %v", ErrSidecarInvalid, err)
	}
	var sidecar SupervisorSidecar
	if err := json.Unmarshal(data, &sidecar); err != nil {
		return SupervisorSidecar{}, fmt.Errorf("%w: %v", ErrSidecarInvalid, err)
	}
	if sidecar.Version != supervisorSidecarVersion {
		return SupervisorSidecar{}, fmt.Errorf("%w: version %d", ErrSidecarInvalid, sidecar.Version)
	}
	return sidecar, nil
}

// removeSupervisorSidecar drops the custody record once no live process
// belongs to it, so a later recovery can never sweep a recycled process
// group id.
func removeSupervisorSidecar(root string) error {
	if err := os.Remove(filepath.Join(root, SupervisorSidecarFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// restartBackoff returns the wait before the nth restart: base doubled on
// every attempt, capped at maxRestartBackoff. A non-positive base disables
// waiting.
func restartBackoff(base time.Duration, restart int) time.Duration {
	if base <= 0 || restart < 1 {
		return 0
	}
	shift := uint(restart - 1)
	if shift > 40 {
		shift = 40
	}
	wait := base << shift
	if wait < base || wait > maxRestartBackoff {
		return maxRestartBackoff
	}
	return wait
}

// mintSessionBearer mints one 32-byte random session secret.
func mintSessionBearer() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("browser supervisor: mint session bearer: %v", err)
	}
	return hex.EncodeToString(buf), nil
}
