package server

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	actool "obsidra-sdk/tool"
	"obsidra/agent"
	"obsidra/browser"
	pgdb "obsidra/db"
	"obsidra/netguard"
	"obsidra/requestpolicy"
)

// The built-in browser_session host tool: one synchronous owner for the whole
// browser workflow of the current RunInfo task. It acquires or derives the
// task's browser lease (the artifact root lives under the task's protected
// tree), launches or reattaches the supervised engine through the browser
// session manager, performs gate-checked navigation whose cross-host
// redirects are resolved by the flow rules BEFORE any request leaves (an
// out-of-scope redirect target is never requested and answers a typed
// refusal naming the host), routes sensitive requests (downloads, form
// fills) through the non-blocking approval flow with one-use invocation
// tokens verified and consumed at call time, captures evidence with
// provenance, and reports lease, checkpoint and artifact pointers only —
// never page content, secrets or raw bodies.

const (
	browserSessionToolName = "browser_session"
	// browserSessionLeaseOwner is the single owner surface holding leases:
	// the tool itself. Lease scoping comes from the RunInfo task, never from
	// the owner string.
	browserSessionLeaseOwner = "browser_session"
	// Sensitive request actions routed through the approval flow. The form
	// fill uses the pinned @playwright/mcp@0.0.83 vocabulary name
	// (browser_fill_form); the download is a request kind, named
	// browser_download, which no MCP tool shares, so it can only ever be
	// asked through this tool.
	browserSessionDownloadAction = "browser_download"
	browserSessionFillAction     = "browser_fill_form"
	// browserSessionDefaultEngine is the engine open acquires when the input
	// names none; playwright-mcp is the fallback a caller may name instead.
	// Only engines registered on the session stack can start — the bundled
	// engines arrive with their deployment (the docker launcher is
	// integration-gated), so an unregistered engine answers an honest typed
	// error rather than a silent failure.
	browserSessionDefaultEngine = "obscura-cdp"
	// browserSessionMaxRedirectHops bounds the redirect chain the navigation
	// driver will follow under the flow rules.
	browserSessionMaxRedirectHops = 5
	// browserSessionMaxDownloadBytes bounds one authorized download.
	browserSessionMaxDownloadBytes = 64 << 20
	// browserSessionAuthTTL bounds how long the tool path remembers asked
	// and approved sensitive requests (the invocation token TTL is the
	// flow's 300s; this sweeps registry entries no token can still back).
	browserSessionAuthTTL = 20 * time.Minute
)

var browserSessionActionSet = map[string]bool{
	"open": true, "navigate": true, "audit_identity": true, "checkpoint": true,
	"screenshot": true, "har": true, "pause": true, "resume": true,
	"close": true, "status": true, "snapshot": true, "click": true,
	"type": true, "key": true, "fill": true, "evaluate": true, "walk": true,
	"walk_compare": true, "dom_xss_check": true,
}

// --- the browser session stack ----------------------------------------------
//
// One stack per Manager, built lazily on the first browser_session use: the
// supervisor (engine processes, crash custody), the session manager
// (reattach or restart-from-checkpoint), and the evidence recorder (captures
// with provenance into the lease's protected root). The approval flow and
// its signing key are installed once by wireBrowserPolicy and shared with
// the nested-MCP hook, so a token minted on any surface verifies on every
// other.

type browserSessionStack struct {
	sup      *browser.Supervisor
	mgr      *browser.Manager
	recorder *browser.EvidenceRecorder
	pg       *pgdb.DB

	// engines is the snapshot of the Manager's registered engines the
	// supervisor was built over; the set is fixed once the stack starts.
	engines map[string]browser.Backend

	handlesMu sync.Mutex
	handles   map[int64]browser.LiveSession

	// adopted holds sessions whose browser process is owned outside the
	// supervisor (for example the per-run Playwright MCP stdio server). They
	// are first-class lease sessions for live view, status and cleanup, but
	// their process lifecycle stays with the owning MCP client.
	adoptedMu sync.Mutex
	adopted   map[int64]browser.LiveSession

	// holders tracks which worker intents are currently using each shared
	// lease. browser_session open derives one live lease per profile slot, so
	// several workers can share it. A worker's close removes only its own
	// holder; the engine is closed and the lease released when the last
	// holder leaves (or when task cleanup closes the lease).
	holdersMu sync.Mutex
	holders   map[int64]map[string]struct{}

	// The one-use authorization registry: what was asked (operation id ->
	// request), what a human approved and is waiting for its token to be
	// presented, and what has been performed (replay refuses). RAM-only,
	// matching the RAM-only signing key: a restart invalidates every
	// outstanding token, exactly like the approval flow's pending registry.
	authMu       sync.Mutex
	authAsks     map[string]browserSessionAuthRequest
	authApproved map[string]browserSessionAuthRequest
	authConsumed map[string]time.Time
}

// browserSessionAuthRequest is one sensitive request in the approval
// protocol, binding the lease, action and the exact arguments a human
// approved. Only the exact approved request may perform.
type browserSessionAuthRequest struct {
	LeaseID int64
	Action  string
	URL     string
	Fill    map[string]string
	At      time.Time
}

func (r browserSessionAuthRequest) matches(url string, fill map[string]string) bool {
	if r.URL != url || len(r.Fill) != len(fill) {
		return false
	}
	for selector, value := range r.Fill {
		if fill[selector] != value {
			return false
		}
	}
	return true
}

// browserSessionStackOf returns the manager's browser session stack, building
// it on first use. It returns nil when no database is wired: every action
// then fails closed with the honest storage-unavailable error.
func (m *Manager) browserSessionStackOf() *browserSessionStack {
	if m == nil || m.pg == nil {
		return nil
	}
	m.browserMu.Lock()
	defer m.browserMu.Unlock()
	if m.browser != nil {
		return m.browser
	}
	leases := m.pg.BrowserLeases()
	engines := make(map[string]browser.Backend, len(m.browserEngines))
	for name, backend := range m.browserEngines {
		engines[name] = backend
	}
	opts := browser.SuperviseOptions{
		WatchdogInterval: time.Second,
		MaxRestarts:      3,
		BackoffBase:      100 * time.Millisecond,
		// The lease's policy columns become engine behavior here: identity,
		// egress through the capture proxy, private-network reach and a
		// per-lease endpoint derived from each launch plan.
		EngineEndpoint:      engineEndpoint(m.browserCfg.network),
		AllowPrivateNetwork: leaseAllowsPrivateNetwork,
		UAFor:               func(lease pgdb.BrowserLease) string { return browserUAForLease(m.pg, lease) },
	}
	if override := m.browserCfg.captureProxy; override != "" {
		if proxyURL, err := url.Parse(override); err == nil {
			opts.CaptureProxy = proxyURL
		}
	} else if trafficStore := m.Traffic(); trafficStore != nil {
		if proxyURL, err := url.Parse(trafficStore.ProxyAddr()); err == nil {
			opts.CaptureProxy = proxyURL
		}
	}
	opts.CaptureProxyFor = func(taskID int64) *url.URL {
		addr, _, ok := m.TaskProxy(taskID)
		if !ok {
			if err := m.EnsureTaskCaptureProxy(taskID); err != nil {
				log.Printf("[browser] task %d capture proxy unavailable: %v", taskID, err)
			}
			addr, _, ok = m.TaskProxy(taskID)
			if !ok {
				return nil
			}
		}
		return taskProxyURLForBrowser(addr, m.browserCfg.captureProxy, m.browserCfg.docker)
	}
	sup := browser.NewSupervisor(leases, engines, opts)
	if m.browserCfg.configured() {
		sup.UseLauncher(m.browserLauncherFor(m.browserCfg))
	}
	mgrOpts := browser.DefaultManagerOptions()
	mgrOpts.CheckpointURLAllowed = func(lease pgdb.BrowserLease, raw string) bool {
		target, perr := url.Parse(raw)
		if perr != nil || target.Host == "" {
			return false
		}
		decision, derr := m.BrowserNavigationGate(lease.TaskID).Check(context.Background(), target, browser.KindNavigation)
		return derr == nil && decision.Allowed
	}
	st := &browserSessionStack{
		sup:          sup,
		mgr:          browser.NewManagerWithOptions(leases, sup, mgrOpts),
		recorder:     browser.NewEvidenceRecorder(browserStackImporter(m), func(artifact browser.Artifact) error { return m.browserEvidenceAnchor(artifact) }),
		pg:           m.pg,
		engines:      engines,
		handles:      map[int64]browser.LiveSession{},
		adopted:      map[int64]browser.LiveSession{},
		holders:      map[int64]map[string]struct{}{},
		authAsks:     map[string]browserSessionAuthRequest{},
		authApproved: map[string]browserSessionAuthRequest{},
		authConsumed: map[string]time.Time{},
	}
	m.browser = st
	return st
}

// browserStackImporter adapts the process-wide traffic store to the evidence
// recorder's narrow importer surface; nil (capture off) keeps captures
// working and makes HAR import fail typed.
func browserStackImporter(m *Manager) browser.TrafficImporter {
	if m == nil || m.Traffic() == nil {
		return nil
	}
	return m.Traffic()
}

// registerBrowserEngine registers one launchable engine backend, the
// surface an engine deployment uses at startup. No engine is registered
// until its deployment lands, so open answers an honest typed error in the
// meantime. Engines register before the first browser_session use; once the
// session stack has started, the supervisor's engine set is fixed and a late
// registration is an honest error.
func (m *Manager) registerBrowserEngine(b browser.Backend) error {
	if m == nil {
		return errors.New("server: no manager to register the browser engine on")
	}
	if b == nil {
		return errors.New("server: the browser engine to register is nil")
	}
	m.browserMu.Lock()
	defer m.browserMu.Unlock()
	if m.browser != nil {
		return errors.New("server: the browser session stack already started, so browser engines can no longer register")
	}
	if m.browserEngines == nil {
		m.browserEngines = map[string]browser.Backend{}
	}
	m.browserEngines[b.Name()] = b
	return nil
}

// engineNames lists the engines this deployment can start, sorted for a stable
// message. The tool description is static, but the engine set is a deployment
// decision, so the open error is where the live truth is reported.
func (st *browserSessionStack) engineNames() []string {
	names := make([]string, 0, len(st.engines))
	for name := range st.engines {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func (st *browserSessionStack) engineNamed(name string) (browser.Backend, bool) {
	backend, ok := st.engines[name]
	return backend, ok
}

func browserLeaseHolderKey(runInfo agent.RunInfo) string {
	if runInfo.IntentID > 0 {
		return "intent:" + strconv.FormatInt(runInfo.IntentID, 10)
	}
	if session := strings.TrimSpace(runInfo.SessionID); session != "" {
		return "session:" + session
	}
	return "task:" + strconv.FormatInt(runInfo.TaskID, 10)
}

func (st *browserSessionStack) addLeaseHolder(leaseID int64, runInfo agent.RunInfo) int {
	if st == nil || leaseID <= 0 {
		return 0
	}
	key := browserLeaseHolderKey(runInfo)
	st.holdersMu.Lock()
	defer st.holdersMu.Unlock()
	if st.holders == nil {
		st.holders = map[int64]map[string]struct{}{}
	}
	if st.holders[leaseID] == nil {
		st.holders[leaseID] = map[string]struct{}{}
	}
	st.holders[leaseID][key] = struct{}{}
	return len(st.holders[leaseID])
}

func (st *browserSessionStack) removeLeaseHolder(leaseID int64, runInfo agent.RunInfo) int {
	if st == nil || leaseID <= 0 {
		return 0
	}
	key := browserLeaseHolderKey(runInfo)
	st.holdersMu.Lock()
	defer st.holdersMu.Unlock()
	if st.holders == nil {
		return 0
	}
	delete(st.holders[leaseID], key)
	remaining := len(st.holders[leaseID])
	if remaining == 0 {
		delete(st.holders, leaseID)
	}
	return remaining
}

func (st *browserSessionStack) clearLeaseHolders(leaseID int64) {
	if st == nil || leaseID <= 0 {
		return
	}
	st.holdersMu.Lock()
	delete(st.holders, leaseID)
	st.holdersMu.Unlock()
}

// shutdown stops every supervised engine (the manager's Close calls it, so a
// graceful stop leaves no engine behind; an abrupt death is the documented
// crash path the sidecar custody sweeps on the next start).
func (st *browserSessionStack) shutdown() {
	if st == nil || st.sup == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = st.sup.Shutdown(ctx)
}

// openSession returns the lease's live session, reattaching a cached handle
// the manager still reports live and otherwise going through OpenSession
// (which reattaches or restarts from the newest checkpoint, sweeping crash
// custody first).
func (st *browserSessionStack) openSession(ctx context.Context, leaseID int64, owner string) (browser.LiveSession, error) {
	if adopted, ok := st.adoptedSession(leaseID); ok {
		return adopted, nil
	}
	st.handlesMu.Lock()
	cached, held := st.handles[leaseID]
	st.handlesMu.Unlock()
	if held && cached != nil {
		if status, ok := st.mgr.Status(leaseID); ok && status.Live && browserSessionHandleAlive(cached) {
			return cached, nil
		}
	}
	session, err := st.mgr.OpenSession(ctx, leaseID, owner)
	if err != nil {
		return nil, err
	}
	st.handlesMu.Lock()
	st.handles[leaseID] = session
	st.handlesMu.Unlock()
	return session, nil
}

func (st *browserSessionStack) adoptSession(leaseID int64, session browser.LiveSession) {
	if st == nil || leaseID <= 0 || session == nil {
		return
	}
	st.adoptedMu.Lock()
	if st.adopted == nil {
		st.adopted = map[int64]browser.LiveSession{}
	}
	st.adopted[leaseID] = session
	st.adoptedMu.Unlock()
}

func (st *browserSessionStack) dropAdoptedSession(leaseID int64, session browser.LiveSession) {
	if st == nil || leaseID <= 0 {
		return
	}
	st.adoptedMu.Lock()
	if current, ok := st.adopted[leaseID]; ok && (session == nil || current == session) {
		delete(st.adopted, leaseID)
	}
	st.adoptedMu.Unlock()
}

func (st *browserSessionStack) adoptedSession(leaseID int64) (browser.LiveSession, bool) {
	if st == nil || leaseID <= 0 {
		return nil, false
	}
	st.adoptedMu.Lock()
	session, ok := st.adopted[leaseID]
	if ok {
		select {
		case <-session.Done():
			delete(st.adopted, leaseID)
			ok = false
		default:
		}
	}
	st.adoptedMu.Unlock()
	return session, ok
}

func browserSessionHandleAlive(session browser.LiveSession) bool {
	select {
	case <-session.Done():
		return false
	default:
	}
	return session.PID() > 0
}

// closeSession closes a cached live handle and drops it from the cache.
func (st *browserSessionStack) closeSession(ctx context.Context, leaseID int64) error {
	if adopted, ok := st.adoptedSession(leaseID); ok {
		st.dropAdoptedSession(leaseID, adopted)
		return adopted.Close(ctx)
	}
	st.handlesMu.Lock()
	handle, held := st.handles[leaseID]
	delete(st.handles, leaseID)
	st.handlesMu.Unlock()
	if !held || handle == nil {
		return nil
	}
	return handle.Close(ctx)
}

// closeTaskEngines stops every browser engine the task still holds. Called
// before a task is deleted or archived: the lease row would cascade away with
// the task, leaving the engine process (and its profile, which holds that
// task's cookies and authenticated sessions) running with nothing left to
// close or reap it. Best-effort by design - a teardown must not fail because
// an engine was already gone - and it never blocks the caller past the close
// budget.
func (m *Manager) closeTaskEngines(ctx context.Context, taskID int64) {
	if m == nil || m.pg == nil || taskID <= 0 {
		return
	}
	stack := m.browserSessionStackOf()
	if stack == nil {
		return
	}
	rows, err := m.pg.Query(`SELECT id FROM browser_leases
WHERE task_id=$1 AND status NOT IN ('expired','released','failed')`, taskID)
	if err != nil {
		log.Printf("[browser] task %d teardown: read leases: %v", taskID, err)
		return
	}
	ids := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			continue
		}
		ids = append(ids, id)
	}
	rows.Close()
	for _, id := range ids {
		// The cached handle tears down the supervised session (process group
		// included); CloseLease covers a session this process tracks but has
		// no cached handle for.
		if err := stack.closeSession(ctx, id); err != nil {
			log.Printf("[browser] task %d teardown: close lease %d: %v", taskID, id, err)
		}
		if err := stack.sup.CloseLease(ctx, id); err != nil {
			log.Printf("[browser] task %d teardown: stop lease %d engine: %v", taskID, id, err)
		}
	}
}

// pruneAuthLocked drops registry entries no token can still back.
func (st *browserSessionStack) pruneAuthLocked() {
	cutoff := time.Now().Add(-browserSessionAuthTTL)
	for operation, request := range st.authAsks {
		if request.At.Before(cutoff) {
			delete(st.authAsks, operation)
		}
	}
	for operation, request := range st.authApproved {
		if request.At.Before(cutoff) {
			delete(st.authApproved, operation)
		}
	}
	for operation, at := range st.authConsumed {
		if at.Before(cutoff) {
			delete(st.authConsumed, operation)
		}
	}
}

// browserEvidenceAnchor anchors one captured artifact to the intent node
// recorded on its lease: an evidence activity row on that node in the task's
// exploration graph, carrying the artifact pointers. Anchoring is what makes
// the chain from browser action to intent-node provenance provable.
func (m *Manager) browserEvidenceAnchor(artifact browser.Artifact) error {
	if m == nil || m.pg == nil || artifact.IntentID == nil || *artifact.IntentID <= 0 {
		return nil
	}
	var explorationID int64
	if err := m.pg.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, artifact.TaskID).Scan(&explorationID); err != nil {
		return err
	}
	kind := ""
	if artifact.Source != nil {
		if value, ok := artifact.Source["kind"].(string); ok {
			kind = value
		}
	}
	metadata, err := json.Marshal(map[string]any{
		"sha256": artifact.SHA256, "path": artifact.Path, "mime": artifact.MIME,
		"lease_id": artifact.LeaseID, "kind": kind,
	})
	if err != nil {
		return err
	}
	summary := "Browser evidence captured"
	if kind != "" {
		summary = "Browser " + kind + " evidence captured"
	}
	if len(artifact.SHA256) >= 12 {
		summary += " (sha " + artifact.SHA256[:12] + ")"
	}
	_, err = m.pg.Exploration(explorationID).AppendActivity(pgdb.Activity{
		NodeID: artifact.IntentID, Worker: "browser", Kind: "evidence",
		Tool: browserSessionToolName, Summary: summary + ".", Metadata: metadata,
	})
	return err
}

// --- lease rows --------------------------------------------------------------

type browserLeaseRow struct {
	id           int64
	taskID       int64
	intentID     *int64
	engine       string
	profilePath  string
	status       string
	awaiting     string
	artifactRoot string
	// expiresAt is the lease TTL deadline. An active row past it is expired
	// even when the periodic reaper has not run yet.
	expiresAt *time.Time
	// lastDetail is the human-readable reason recorded with the status. It is
	// what tells a pause apart from a lease held after an approval timeout:
	// both are status "blocked", but only the pause may be cleared by the
	// agent itself.
	lastDetail string
}

func (m *Manager) browserLeaseRowWhere(where string, args ...any) (browserLeaseRow, bool, error) {
	var row browserLeaseRow
	var intentID sql.NullInt64
	var expiresAt sql.NullTime
	err := m.pg.QueryRow(`SELECT id, task_id, intent_id, engine, profile_path, status, awaiting_operation, artifact_root, expires_at, COALESCE(last_detail,'')
FROM browser_leases `+where, args...).
		Scan(&row.id, &row.taskID, &intentID, &row.engine, &row.profilePath, &row.status, &row.awaiting, &row.artifactRoot, &expiresAt, &row.lastDetail)
	if errors.Is(err, sql.ErrNoRows) {
		return row, false, nil
	}
	if err != nil {
		return row, false, err
	}
	if intentID.Valid && intentID.Int64 > 0 {
		value := intentID.Int64
		row.intentID = &value
	}
	if expiresAt.Valid {
		value := expiresAt.Time
		row.expiresAt = &value
	}
	return row, true, nil
}

func (m *Manager) browserLeaseRowByID(leaseID int64) (browserLeaseRow, bool, error) {
	return m.browserLeaseRowWhere(`WHERE id=$1`, leaseID)
}

// browserSessionTaskLease resolves the caller-named lease for the CURRENT
// run. The lease is never trusted from caller metadata: it is read from the
// store and must belong to the run's task, so one task's run can never
// operate another task's lease however it is named.
func (s *Server) browserSessionTaskLease(action string, runInfo agent.RunInfo, leaseID int64) (browserLeaseRow, actool.Result, bool) {
	empty := actool.Result{}
	if leaseID <= 0 {
		return browserLeaseRow{}, browserSessionError(action, "browser_session requires the lease_id returned by open"), false
	}
	// Enforce the TTL before every lookup, not only on the periodic reaper's
	// schedule: an active row past expires_at must never act or be reused.
	s.reapExpiredBrowserLeases()
	row, found, err := s.m.browserLeaseRowByID(leaseID)
	if err != nil {
		return browserLeaseRow{}, browserSessionError(action, "the browser lease could not be read"), false
	}
	if !found {
		return browserLeaseRow{}, browserSessionError(action, "browser lease "+strconv.FormatInt(leaseID, 10)+" is unavailable"), false
	}
	if row.taskID != runInfo.TaskID {
		return browserLeaseRow{}, browserSessionError(action,
			"browser lease "+strconv.FormatInt(leaseID, 10)+" belongs to another task"), false
	}
	if action != "status" && action != "close" {
		if stack := s.m.browserSessionStackOf(); stack != nil {
			stack.addLeaseHolder(row.id, runInfo)
		}
	}
	return row, empty, true
}

// browserSessionResolveLease lets read-only status omit lease_id and resolve
// the task's current live lease, falling back to the newest historical lease.
// Every mutating action still requires the explicit lease_id returned by open.
func (s *Server) browserSessionResolveLease(action string, runInfo agent.RunInfo, leaseID int64) (browserLeaseRow, actool.Result, bool) {
	if leaseID > 0 || action != "status" {
		return s.browserSessionTaskLease(action, runInfo, leaseID)
	}
	s.reapExpiredBrowserLeases()
	row, found, err := s.m.browserLeaseRowWhere(
		`WHERE task_id=$1 AND status NOT IN ('expired','released','failed') ORDER BY id DESC LIMIT 1`, runInfo.TaskID)
	if err != nil {
		return browserLeaseRow{}, browserSessionError(action, "the task's browser lease could not be read"), false
	}
	if !found {
		row, found, err = s.m.browserLeaseRowWhere(`WHERE task_id=$1 ORDER BY id DESC LIMIT 1`, runInfo.TaskID)
	}
	if err != nil {
		return browserLeaseRow{}, browserSessionError(action, "the task's browser lease could not be read"), false
	}
	if !found {
		return browserLeaseRow{}, browserSessionError(action, "no browser lease exists for this task; open one first"), false
	}
	return row, actool.Result{}, true
}

// browserApprovalTimeoutDetail is the lease detail the approval flow records
// when a human never decided in time. The lease is "blocked" like a paused
// one, but clearing it is a human decision, not the agent's.
const browserApprovalTimeoutDetail = "browser approval timed out"

// browserSessionTrafficGate refuses an action that would make the engine touch
// the target while the lease is not active. Resolution 4 of the design requires
// an approval-held lease to send no traffic and Resolution 7 requires a paused
// lease to keep its backend alive while blocking new actions; without this gate
// both were labels the tool never consulted, so a paused or approval-held lease
// kept navigating, screenshotting and downloading.
func browserSessionTrafficGate(action string, row browserLeaseRow, stack *browserSessionStack) (actool.Result, bool) {
	if row.expiresAt != nil && !row.expiresAt.After(time.Now()) {
		return browserSessionError(action, "the browser lease has expired; open a fresh one"), false
	}
	if stack != nil && stack.pg != nil {
		tk, err := stack.pg.BrowserTakeovers().ActiveForLease(context.Background(), row.id)
		if err != nil {
			return browserSessionError(action, "the browser takeover state could not be verified; the action was refused"), false
		}
		if tk != nil {
			return browserSessionError(action, fmt.Sprintf("browser lease %d is held by operator takeover state %s; the agent cannot act until the operator releases or resumes it", row.id, tk.State)), false
		}
	}
	switch row.status {
	case pgdb.BrowserLeaseStatusActive, pgdb.BrowserLeaseStatusDegraded:
		return actool.Result{}, true
	case pgdb.BrowserLeaseStatusAwaitingApproval:
		// Resolution 4: an approval-held lease sends no traffic. The agent
		// polls by re-invoking the SAME sensitive request; browserSessionNavigate
		// routes only a download/fill request into the approval flow. Every
		// other target-touching action (including a plain navigate,
		// screenshot, audit, checkpoint, open) is refused here. status and
		// close stay available outside this gate.
		return browserSessionError(action,
			"a browser approval is pending for this lease; only the exact pending request may be re-invoked (status and close remain available)"), false
	case pgdb.BrowserLeaseStatusBlocked:
		if strings.EqualFold(strings.TrimSpace(row.lastDetail), browserApprovalTimeoutDetail) {
			return browserSessionError(action,
				"the browser lease is held after an approval timed out; a human must clear it before the browser can act again"), false
		}
		return browserSessionError(action,
			"the browser lease is paused; resume it before issuing further browser actions"), false
	case pgdb.BrowserLeaseStatusExpired, pgdb.BrowserLeaseStatusReleased:
		return browserSessionError(action, "the browser lease is "+row.status+" and cannot act"), false
	}
	// Active and degraded act normally. A failed lease is the designed
	// recovery path: the next action restarts the engine from its checkpoint.
	return actool.Result{}, true
}

// --- tool construction --------------------------------------------------------

// browserSessionArgs is the tool's whole input surface.
type browserSessionArgs struct {
	Action        string            `json:"action"`
	Engine        string            `json:"engine"`
	LeaseID       int64             `json:"lease_id"`
	URL           string            `json:"url"`
	Download      bool              `json:"download"`
	Fill          map[string]string `json:"fill"`
	Token         string            `json:"token"`
	HAR           string            `json:"har"`
	ProfileSlot   string            `json:"profile_slot"`
	ProxyPolicy   string            `json:"proxy_policy"`
	Ref           string            `json:"ref"`
	Text          string            `json:"text"`
	Key           string            `json:"key"`
	Script        string            `json:"script"`
	MaxPages      int               `json:"max_pages"`
	UnauthLeaseID int64             `json:"unauth_lease_id"`
	AuthLeaseID   int64             `json:"auth_lease_id"`
	Param         string            `json:"param"`
	Payload       string            `json:"payload"`
}

// browserTools builds the synchronous browser session host tool.
func (s *Server) browserTools() []actool.CoreTool {
	return []actool.CoreTool{s.toolBrowserSession()}
}

func (s *Server) toolBrowserSession() actool.CoreTool {
	return wrTool(browserSessionToolName,
		"Drive the current task's supervised browser session in one synchronous tool. "+
			"open acquires (or derives) the task's browser lease, launches or reattaches the engine, and reports its identity audit and resume state; "+
			"navigate is asset-gate checked before any request leaves, follows only redirects the flow rules allow (an out-of-scope redirect target is never requested and answers redirect_out_of_scope naming the host), and loads the page through the engine; "+
			"audit_identity re-runs the identity audit, checkpoint snapshots the session state, screenshot captures SHA-addressed protected evidence with intent provenance, "+
			"har imports an externally captured HAR into recorded traffic with deterministic ids, and pause/resume/close/status manage the lease honestly. "+
			"snapshot returns a bounded DOM element snapshot with refs; click/type/key/fill/evaluate drive the live page through those refs (type/key/fill and mutating evaluate are sensitive and use the existing approval flow). "+
			"walk performs a bounded read-only same-origin link walk (up to max_pages, default 5) starting at url or the current page and returns each page snapshot plus the aggregated map the walk discovered: routes (anchor links), endpoints (XHR/fetch/beacon URLs the pages called), js_files (scripts, modulepreloads, script resources) and forms (action, method, field names/types, never values). "+
			"Use walk after open to map a surface; pair it with profile_slot=unauth and an authenticated slot to compare what each identity can reach. "+
			"walk_compare walks two leases (unauth_lease_id and auth_lease_id) from the same seed url and returns both maps plus the identity diff: auth_only / unauth_only / shared routes, endpoints and js_files. "+
			"dom_xss_check navigates the lease to url, reads an execution marker, navigates again with payload (default an img onerror marker) injected into query parameter param (default q) and reports executed=true when the marker appears only after the payload. "+
			"Open one lease per profile_slot first (e.g. profile_slot=unauth and profile_slot=account-a, log in on the authenticated one), then compare. "+
			"Downloads and form fills are sensitive: browser_file_upload always asks for approval (the first request returns APPROVAL_REQUIRED with an operation id and never blocks a worker; after approval the same request returns a one-use authorization token and re-invoking with it performs exactly that request once; a replayed token is refused). With browser_auto_approve enabled, downloads and form fills are auto-approved like browser_evaluate. "+
			"Returns lease, checkpoint and artifact pointers only; never page content, secrets or raw bodies. "+
			"Only engines registered on this deployment can start; omit engine for the default, and an open error names the available engines when the requested one is missing.",
		objSchema(map[string]any{
			"action":          map[string]any{"type": "string", "enum": []string{"open", "navigate", "audit_identity", "checkpoint", "screenshot", "har", "pause", "resume", "close", "status", "snapshot", "click", "type", "key", "fill", "evaluate", "walk", "walk_compare", "dom_xss_check"}, "description": "which operation to run"},
			"engine":          map[string]any{"type": "string", "description": "open only: engine to hold; omit for the deployment default (obscura-cdp). Generic aliases like playwright/chrome auto-resolve to the registered default."},
			"profile_slot":    map[string]any{"type": "string", "description": "open only: optional isolated profile slot (e.g. account-a, account-b, unauth) so Account A, Account B, and unauthenticated flows keep separate concurrent cookie/storage jars"},
			"proxy_policy":    map[string]any{"type": "string", "enum": []string{"capture-proxy", "direct"}, "description": "open only: default capture-proxy when recording is active; use direct for normal-TLS login on strict bot/Cloudflare walls. The policy is fixed for the lease lifetime — switching requires close + open (new profile, session state lost)"},
			"lease_id":        map[string]any{"type": "integer", "description": "the lease to operate on, as returned by open (required for every action except open and status; status resolves the task's current live lease when omitted); it must belong to the current task"},
			"url":             map[string]any{"type": "string", "description": "navigate only: the http or https target"},
			"download":        map[string]any{"type": "boolean", "description": "navigate only: the request is a file download (asks for approval unless browser_auto_approve is enabled)"},
			"fill":            map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "navigate or fill: form fields (selector -> value). On navigate it fills after the page loads; fill uses native input/change events. Auto-approved when browser_auto_approve is enabled, otherwise asks first"},
			"ref":             map[string]any{"type": "string", "description": "click/type only: element ref from the latest snapshot, e.g. r1"},
			"text":            map[string]any{"type": "string", "description": "type only: bounded text to insert into the focused ref"},
			"key":             map[string]any{"type": "string", "description": "key only: Enter, Tab, Backspace, Delete, Escape, arrows, Home, End, PageUp or PageDown"},
			"script":          map[string]any{"type": "string", "description": "evaluate only: bounded JavaScript expression; read-only payloads use the classifier, mutating payloads require approval"},
			"max_pages":       map[string]any{"type": "integer", "description": "walk only: maximum pages to snapshot (default 5, max 10)"},
			"unauth_lease_id": map[string]any{"type": "integer", "description": "walk_compare only: lease id of the unauthenticated profile slot walk"},
			"auth_lease_id":   map[string]any{"type": "integer", "description": "walk_compare only: lease id of the authenticated profile slot walk"},
			"param":           map[string]any{"type": "string", "description": "dom_xss_check only: query parameter to inject the payload into (default q)"},
			"payload":         map[string]any{"type": "string", "description": "dom_xss_check only: payload to inject (default an img onerror marker that sets window.__obsidraXss=1)"},
			"token":           map[string]any{"type": "string", "description": "navigate only: the one-use authorization token an approved sensitive request returned"},
			"har":             map[string]any{"type": "string", "description": "har only: the externally captured HAR JSON to import into recorded traffic"},
		}, "action"),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var args browserSessionArgs
			if err := json.Unmarshal(input, &args); err != nil {
				return browserSessionError("", "invalid browser_session input"), nil
			}
			action := strings.TrimSpace(args.Action)
			if !browserSessionActionSet[action] {
				return browserSessionError(action, "browser_session action must be one of open, navigate, audit_identity, checkpoint, screenshot, har, pause, resume, close, status, snapshot, click, type, key, fill, evaluate or walk"), nil
			}
			runInfo := agent.RunInfoFrom(ctx)
			if runInfo.TaskID <= 0 {
				return browserSessionError(action, "browser_session requires a task context, so it can only run from a task run"), nil
			}
			if s == nil || s.m == nil || s.m.PG() == nil {
				return browserSessionError(action, "browser_session storage is unavailable"), nil
			}
			stack := s.m.browserSessionStackOf()
			if stack == nil {
				return browserSessionError(action, "browser_session storage is unavailable"), nil
			}
			// Serialize agent browser actions with operator takeover/control for
			// the same lease. status is read-only and never waits on the lock.
			// open resolves/acquires its own lease id and locks it below.
			if args.LeaseID > 0 && action != "status" && action != "open" {
				rt := s.takeoverRuntime()
				lock := rt.leaseLock(args.LeaseID)
				lock.Lock()
				defer lock.Unlock()
				rt.touchLease(args.LeaseID)
			}
			switch action {
			case "open":
				return s.browserSessionOpen(ctx, runInfo, args, stack)
			case "navigate":
				return s.browserSessionNavigate(ctx, runInfo, args, stack)
			case "audit_identity":
				return s.browserSessionAuditIdentity(ctx, runInfo, args.LeaseID, stack)
			case "checkpoint":
				return s.browserSessionCheckpoint(ctx, runInfo, args.LeaseID, stack)
			case "screenshot":
				return s.browserSessionScreenshot(ctx, runInfo, args.LeaseID, stack)
			case "har":
				return s.browserSessionHAR(ctx, runInfo, args.LeaseID, args.HAR, stack)
			case "pause":
				return s.browserSessionPauseResume(ctx, runInfo, args.LeaseID, true)
			case "resume":
				return s.browserSessionPauseResume(ctx, runInfo, args.LeaseID, false)
			case "close":
				return s.browserSessionClose(ctx, runInfo, args.LeaseID, stack)
			case "status":
				return s.browserSessionStatus(ctx, runInfo, args.LeaseID, stack)
			case "snapshot":
				return s.browserSessionDOMSnapshot(ctx, runInfo, args, stack)
			case "click":
				return s.browserSessionDOMClick(ctx, runInfo, args, stack)
			case "type":
				return s.browserSessionDOMType(ctx, runInfo, args, stack)
			case "key":
				return s.browserSessionDOMKey(ctx, runInfo, args, stack)
			case "fill":
				return s.browserSessionDOMFill(ctx, runInfo, args, stack)
			case "evaluate":
				return s.browserSessionDOMEvaluate(ctx, runInfo, args, stack)
			case "walk":
				return s.browserSessionDOMWalk(ctx, runInfo, args, stack)
			case "walk_compare":
				return s.browserSessionDOMWalkCompare(ctx, runInfo, args, stack)
			case "dom_xss_check":
				return s.browserSessionDOMXssCheck(ctx, runInfo, args, stack)
			}
			return browserSessionError(action, "browser_session action must be one of open, navigate, audit_identity, checkpoint, screenshot, har, pause, resume, close, status, snapshot, click, type, key, fill, evaluate or walk"), nil
		})
}

// browserSessionJSON renders one action outcome; isErr marks every result
// where the requested operation did not perform (typed refusals and
// approval asks), so the model can tell them from completed work.
func browserSessionJSON(body any, isErr bool) (actool.Result, error) {
	result, err := jsonResult(body)
	if err == nil {
		result.IsError = isErr
	}
	return result, err
}

// browserSessionError renders one typed tool error as public JSON.
func browserSessionError(action, message string) actool.Result {
	result, _ := jsonResult(map[string]any{"action": action, "error": message})
	result.IsError = true
	return result
}

// seedBrowserTools keeps browser_session visible and bound to planner/worker
// by default so SPA/browser/JS flows can be exercised without a manual opt-in.
func (s *Server) seedBrowserTools() {
	if s == nil || s.m == nil || s.m.PG() == nil {
		return
	}
	agents := json.RawMessage(`["planner","worker"]`)
	for _, tool := range s.browserTools() {
		schema, _ := json.Marshal(tool.InputSchema())
		if err := s.m.PG().SeedTool(tool.Name(), tool.Description(), schema, agents); err != nil {
			continue
		}
		if _, err := s.m.PG().Exec(`UPDATE tools SET deferred=false WHERE key=$1 AND system=true`, tool.Name()); err != nil {
			log.Printf("[browser] clear deferral for %s failed: %v", tool.Name(), err)
		}
	}
	// SeedTool is first-insert-only; existing databases seeded when
	// browser_session was deferred/unbound need the planner+worker default
	// backfilled explicitly. AddAgentToToolBinding is idempotent.
	if err := s.m.PG().AddAgentToToolBinding("planner", []string{browserSessionToolName}); err != nil {
		log.Printf("[browser] bind browser_session to planner failed: %v", err)
	}
	if err := s.m.PG().AddAgentToToolBinding("worker", []string{browserSessionToolName}); err != nil {
		log.Printf("[browser] bind browser_session to worker failed: %v", err)
	}
	s.reconcileStaleBrowserLeasesOnStartup()
	// A takeover row that survived a process restart is never silently
	// returned to agent-active; mark it interrupted so explicit recovery is
	// required. Existing lease expiry reconciliation remains authoritative.
	if n, err := s.m.PG().BrowserTakeovers().MarkInterrupted(context.Background(), "service_restart"); err != nil {
		log.Printf("[browser] takeover restart reconciliation failed: %v", err)
	} else if n > 0 {
		log.Printf("[browser] marked %d active takeover(s) interrupted after service restart", n)
	}
	if s.ctx != nil {
		go s.reapOrphanBrowserEnginesLoop()
		go s.browserTakeoverWatchdog(s.ctx)
	}
}

// orphanEngineContainerName is the deterministic Docker container name
// browser/launcher.go gives a lease's engine (obsidra-engine-<leaseID>).
func orphanEngineContainerName(leaseID int64) string {
	return fmt.Sprintf("obsidra-engine-%d", leaseID)
}

// existingEngineContainers lists the obsidra-engine-* containers that
// actually exist right now. `docker rm -f` exits 0 for a missing container, so
// the old unconditional loop logged "removed orphan engine container" and
// re-ran one docker CLI call per expired lease on every reaper tick forever
// (108 expired leases every 2 minutes on the live host). One `docker ps -a`
// per call replaces that.
func existingEngineContainers(dockerBin string) map[string]struct{} {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, dockerBin, "ps", "-a", "--format", "{{.Names}}").Output()
	if err != nil {
		return nil
	}
	names := make(map[string]struct{})
	for _, line := range strings.Split(string(out), "\n") {
		name := strings.TrimSpace(line)
		if strings.HasPrefix(name, "obsidra-engine-") {
			names[name] = struct{}{}
		}
	}
	return names
}

// filterExistingOrphanEngineIDs keeps only the lease ids whose engine
// container is present in existing. It is a pure helper so the filtering is
// unit-testable without Docker.
func filterExistingOrphanEngineIDs(leaseIDs []int64, existing map[string]struct{}) []int64 {
	if len(leaseIDs) == 0 || len(existing) == 0 {
		return nil
	}
	out := make([]int64, 0, len(leaseIDs))
	for _, id := range leaseIDs {
		if _, ok := existing[orphanEngineContainerName(id)]; ok {
			out = append(out, id)
		}
	}
	return out
}

// removeOrphanBrowserEngines stops engine containers left behind by leases from
// a previous backend process. Lease IDs are never reused, so removing the named
// container for an expired lease is safe; the old reconcile only marked rows
// expired, leaving containers and cookie profiles alive for days (live: six
// obsidra-engine containers up 5–6 days after their leases expired on restart).
func (s *Server) removeOrphanBrowserEngines(leaseIDs []int64) {
	if len(leaseIDs) == 0 {
		return
	}
	dockerBin, err := exec.LookPath("docker")
	if err != nil {
		return
	}
	leaseIDs = filterExistingOrphanEngineIDs(leaseIDs, existingEngineContainers(dockerBin))
	if len(leaseIDs) == 0 {
		return
	}
	for _, id := range leaseIDs {
		name := orphanEngineContainerName(id)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		out, rerr := exec.CommandContext(ctx, dockerBin, "rm", "-f", name).CombinedOutput()
		cancel()
		if rerr != nil {
			msg := strings.TrimSpace(string(out))
			if !strings.Contains(msg, "No such container") {
				log.Printf("[browser] orphan engine cleanup %s: %v (%s)", name, rerr, msg)
			}
			continue
		}
		log.Printf("[browser] removed orphan engine container %s", name)
	}
}

// reapExpiredBrowserLeases marks every non-terminal lease whose TTL has
// passed as expired and stops the engine/supervisor session it holds. It is
// called by the periodic reaper and on lease lookup so an active lease past
// its TTL can never be reused before the timer next fires.
func (s *Server) reapExpiredBrowserLeases() []int64 {
	if s == nil || s.m == nil || s.m.PG() == nil {
		return nil
	}
	leases := s.m.PG().BrowserLeases()
	if leases == nil {
		return nil
	}
	ids, err := leases.ReapExpired(time.Now())
	if err != nil {
		log.Printf("[browser] lease TTL reap failed: %v", err)
		return nil
	}
	if len(ids) > 0 {
		s.stopBrowserEngineLeases(ids)
	}
	return ids
}

// stopBrowserEngineLeases closes any cached manager handle and supervised
// engine for the leases, then removes containers left by a crashed process.
func (s *Server) stopBrowserEngineLeases(ids []int64) {
	if len(ids) == 0 || s == nil || s.m == nil {
		return
	}
	stack := s.m.browserSessionStackOf()
	var orphanIDs []int64
	for _, id := range ids {
		// An expired lease with a paused/controlled operator handoff is owned
		// by the takeover watchdog: it must checkpoint and close the handoff
		// first. Do not tear the engine down underneath that checkpoint.
		if s.m != nil && s.m.pg != nil {
			if active, aerr := s.m.pg.BrowserTakeovers().ActiveForLease(context.Background(), id); aerr == nil && active != nil &&
				(active.State == pgdb.BrowserTakeoverPaused || active.State == pgdb.BrowserTakeoverControlled) {
				continue
			}
		}
		if stack != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			if err := stack.closeSession(ctx, id); err != nil {
				log.Printf("[browser] expired lease %d: close session: %v", id, err)
			}
			if stack.sup != nil {
				if err := stack.sup.CloseLease(ctx, id); err != nil {
					log.Printf("[browser] expired lease %d: stop engine: %v", id, err)
				}
			}
			cancel()
			if stack.sup != nil && stack.sup.Tracks(id) {
				// CloseLease already stopped the engine (and a docker
				// container); do not run a name-based docker rm that could
				// target another instance's container with the same lease id.
				continue
			}
		}
		orphanIDs = append(orphanIDs, id)
	}
	s.removeOrphanBrowserEngines(orphanIDs)
}

// reapOrphanBrowserEnginesOnce runs one bounded browser maintenance pass:
// enforce lease TTLs, clean stopped/idle sessions, then remove containers left
// behind by leases already marked expired (including startup-reconciled rows).
func (s *Server) reapOrphanBrowserEnginesOnce() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	s.reapExpiredBrowserLeases()
	s.sweepBrowserCleanup()
	// Also retry container cleanup for rows already expired (including those
	// reconciled at startup and those reaped above).
	rows, qerr := s.m.pg.Query(`SELECT id FROM browser_leases WHERE status='expired' ORDER BY id DESC LIMIT 200`)
	if qerr != nil {
		return
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	stack := s.m.browserSessionStackOf()
	var orphanIDs []int64
	for _, id := range ids {
		if stack == nil || stack.sup == nil || !stack.sup.Tracks(id) {
			orphanIDs = append(orphanIDs, id)
		}
	}
	s.removeOrphanBrowserEngines(orphanIDs)
}

// reapOrphanBrowserEnginesLoop periodically enforces lease TTLs, runs browser
// cleanup, and removes engine containers for expired browser leases. ReapExpired
// now has a production caller, so a lease that expires at runtime is actually
// marked expired and its engine is stopped instead of being reused forever.
func (s *Server) reapOrphanBrowserEnginesLoop() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	s.reapOrphanBrowserEnginesOnce()
	ticker := time.NewTicker(2 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			s.reapOrphanBrowserEnginesOnce()
		}
	}
}

// reconcileStaleBrowserLeasesOnStartup expires browser_leases left in active,
// awaiting_approval, or degraded states from a previous backend process so
// workers never inherit dead pre-restart leases via lookupActiveLease.
func (s *Server) reconcileStaleBrowserLeasesOnStartup() {
	if s == nil || s.m == nil || s.m.PG() == nil {
		return
	}
	rows, err := s.m.PG().Query(`
UPDATE browser_leases
SET status = 'expired',
    awaiting_operation = '',
    last_detail = CASE WHEN COALESCE(last_detail, '') = '' THEN 'expired on backend restart' ELSE last_detail END,
    updated_at = now()
WHERE status IN ('active', 'awaiting_approval', 'degraded')
  AND NOT EXISTS (
      SELECT 1 FROM browser_takeovers t
      WHERE t.lease_id = browser_leases.id AND t.state <> 'released'
  )
RETURNING id`)
	if err != nil {
		log.Printf("[browser] startup lease reconciliation failed: %v", err)
		return
	}
	var expiredIDs []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			expiredIDs = append(expiredIDs, id)
		}
	}
	rows.Close()
	if n := len(expiredIDs); n > 0 {
		log.Printf("[browser] expired %d orphaned browser lease(s) from prior backend run", n)
		s.removeOrphanBrowserEngines(expiredIDs)
	}
}

// --- open ---------------------------------------------------------------------

// resolveBrowserSessionEngine resolves an open request's engine argument.
// Generic browser aliases (playwright, playwright-mcp, chrome, chromium,
// browser, camoufox, default) fall back to the deployment's registered default
// engine instead of failing when only obscura-cdp is deployed.
func resolveBrowserSessionEngine(engineArg string, isRegistered func(string) bool, available []string) (engine, note string, ok bool) {
	req := strings.TrimSpace(engineArg)
	if req == "" {
		if isRegistered(browserSessionDefaultEngine) {
			return browserSessionDefaultEngine, "", true
		}
		if len(available) > 0 && isRegistered(available[0]) {
			return available[0], "", true
		}
		return "", "", false
	}
	if isRegistered(req) {
		return req, "", true
	}
	switch strings.ToLower(req) {
	case "playwright", "playwright-mcp", "chrome", "chromium", "browser", "camoufox", "default":
		if isRegistered(browserSessionDefaultEngine) {
			return browserSessionDefaultEngine, fmt.Sprintf("requested engine %q resolved to deployment default %q", req, browserSessionDefaultEngine), true
		}
		if len(available) > 0 && isRegistered(available[0]) {
			return available[0], fmt.Sprintf("requested engine %q resolved to registered engine %q", req, available[0]), true
		}
	}
	return "", "", false
}

func sanitizeBrowserProfileSlot(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	var b strings.Builder
	prevDash := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
		if b.Len() >= 32 {
			break
		}
	}
	return strings.Trim(b.String(), "-")
}

func browserSessionProfilePath(browserDir, engine, profileSlot string) string {
	slot := sanitizeBrowserProfileSlot(profileSlot)
	if slot == "" {
		return filepath.Join(browserDir, "profiles", engine)
	}
	return filepath.Join(browserDir, "profiles", engine, slot)
}

func resolveBrowserProxyPolicy(requested string, captureActive bool) (string, error) {
	p := strings.ToLower(strings.TrimSpace(requested))
	switch p {
	case "":
		if captureActive {
			return "capture-proxy", nil
		}
		return "direct", nil
	case "direct":
		return "direct", nil
	case "capture-proxy":
		if !captureActive {
			return "direct", nil
		}
		return "capture-proxy", nil
	default:
		return "", fmt.Errorf("proxy_policy must be capture-proxy or direct, got %q", requested)
	}
}

func (s *Server) browserSessionOpen(ctx context.Context, runInfo agent.RunInfo, args browserSessionArgs, stack *browserSessionStack) (actool.Result, error) {
	// Expire TTL-lapsed leases before deriving a live slot, so an abandoned
	// lease is never reattached forever.
	s.reapExpiredBrowserLeases()
	available := stack.engineNames()
	engine, _, registered := resolveBrowserSessionEngine(args.Engine, func(name string) bool {
		_, ok := stack.engineNamed(name)
		return ok
	}, available)
	if !registered {
		req := strings.TrimSpace(args.Engine)
		if req == "" {
			req = browserSessionDefaultEngine
		}
		return browserSessionError("open",
			"engine "+req+" is not registered on this deployment; available engines: "+strings.Join(available, ", ")), nil
	}
	proxyPolicy, perr := resolveBrowserProxyPolicy(args.ProxyPolicy, s.m.Traffic() != nil)
	if perr != nil {
		return browserSessionError("open", perr.Error()), nil
	}
	browserDir := filepath.Join(s.m.dir, "data", "protected", "tasks", strconv.FormatInt(runInfo.TaskID, 10), "browser")
	profile := browserSessionProfilePath(browserDir, engine, args.ProfileSlot)

	// Derive the task's live lease for this (engine, profile) slot when one exists;
	// terminal rows free the slot for a fresh acquire. Different profile_slot values
	// (e.g. account-a, account-b, unauth) get distinct isolated cookie/storage profiles.
	if row, found, err := s.m.browserLeaseRowWhere(
		`WHERE task_id=$1 AND engine=$2 AND profile_path=$3 AND status NOT IN ('expired','released','failed') ORDER BY id DESC LIMIT 1`,
		runInfo.TaskID, engine, profile); err != nil {
		return browserSessionError("open", "the task's browser lease could not be read"), nil
	} else if found {
		rt := s.takeoverRuntime()
		lock := rt.leaseLock(row.id)
		lock.Lock()
		current, stillFound, rerr := s.m.browserLeaseRowWhere(`WHERE id=$1 AND task_id=$2`, row.id, runInfo.TaskID)
		if rerr != nil {
			lock.Unlock()
			return browserSessionError("open", "the task's browser lease could not be read"), nil
		}
		if stillFound && !pgdb.BrowserLeaseStatusTerminal(current.status) &&
			(current.expiresAt == nil || current.expiresAt.After(time.Now())) {
			res, oerr := s.browserSessionOpenLease(ctx, runInfo, current, stack)
			lock.Unlock()
			return res, oerr
		}
		lock.Unlock()
		// The overlapping action closed or expired the derived lease; fall
		// through to acquire a fresh one instead of launching on a dead row.
	}

	leases := s.m.PG().BrowserLeases()
	lease, err := leases.Acquire(pgdb.BrowserLease{
		TaskID:       runInfo.TaskID,
		IntentID:     positiveIDPtr(runInfo.IntentID),
		Engine:       engine,
		ProfilePath:  profile,
		Owner:        browserSessionLeaseOwner,
		ProxyPolicy:  proxyPolicy,
		UAPolicy:     "default",
		Status:       pgdb.BrowserLeaseStatusActive,
		ArtifactRoot: browserDir,
		Endpoint:     map[string]any{},
		// A lease that is never closed must still expire and be reaped: an
		// abandoned lease otherwise holds its (engine, profile) pair forever.
		ExpiresAt: browserLeaseExpiry(time.Now(), s.m.browserLeaseTTL()),
	})
	if err != nil {
		if errors.Is(err, pgdb.ErrBrowserLeaseAlreadyHeld) {
			return browserSessionError("open", "the task already holds a browser lease for this engine; derive it by opening again"), nil
		}
		return browserSessionError("open", "the browser lease could not be acquired"), nil
	}
	// The per-lease protected artifact root embeds the lease id; the row is
	// updated owner-checked right after the acquire that minted it.
	root := filepath.Join(browserDir, strconv.FormatInt(lease.ID, 10))
	if _, err := s.m.PG().Exec(`UPDATE browser_leases SET artifact_root=$2 WHERE id=$1 AND owner=$3`,
		lease.ID, root, browserSessionLeaseOwner); err != nil {
		_ = leases.Release(lease.ID, browserSessionLeaseOwner)
		return browserSessionError("open", "the browser lease's protected artifact root could not be recorded"), nil
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		_ = leases.Release(lease.ID, browserSessionLeaseOwner)
		return browserSessionError("open", "the browser lease's protected artifact root could not be created"), nil
	}
	if _, found, err := s.m.browserLeaseRowByID(lease.ID); err != nil || !found {
		_ = leases.Release(lease.ID, browserSessionLeaseOwner)
		return browserSessionError("open", "the browser lease could not be read back"), nil
	}
	rt := s.takeoverRuntime()
	lock := rt.leaseLock(lease.ID)
	lock.Lock()
	current, stillFound, rerr := s.m.browserLeaseRowByID(lease.ID)
	if rerr != nil || !stillFound {
		lock.Unlock()
		return browserSessionError("open", "the browser lease was removed while opening"), nil
	}
	if pgdb.BrowserLeaseStatusTerminal(current.status) ||
		(current.expiresAt != nil && !current.expiresAt.After(time.Now())) {
		lock.Unlock()
		return browserSessionError("open", "the browser lease ended while opening; call open again for a fresh lease"), nil
	}
	res, oerr := s.browserSessionOpenLease(ctx, runInfo, current, stack)
	lock.Unlock()
	return res, oerr
}

// browserSessionOpenLease opens (or reattaches) the lease's session, audits
// the engine identity and reports the honest lease and resume state.
func (s *Server) browserSessionOpenLease(ctx context.Context, runInfo agent.RunInfo, row browserLeaseRow, stack *browserSessionStack) (actool.Result, error) {
	s.takeoverRuntime().touchLease(row.id)
	if gateFail, allowed := browserSessionTrafficGate("open", row, stack); !allowed {
		return gateFail, nil
	}
	session, openFail, opened := s.browserSessionOpenForAction(ctx, "open", row, stack)
	if !opened {
		return openFail, nil
	}
	stack.addLeaseHolder(row.id, runInfo)
	report, auditErr := browser.AuditIdentity(session)
	if auditErr != nil {
		report = browser.IdentityReport{Degraded: true, Consistent: false,
			Warnings: []string{"the identity audit could not run: " + auditErr.Error()}}
	}
	// The identity audit maps onto the lease status honestly, but never
	// disturbs a pending approval or a user pause: the approval flow owns
	// the awaiting transition and the pause command owns the blocked one.
	if row.status != pgdb.BrowserLeaseStatusAwaitingApproval && row.status != pgdb.BrowserLeaseStatusBlocked {
		if report.Degraded && row.status != pgdb.BrowserLeaseStatusDegraded {
			_ = setBrowserLeaseStatusOwned(s.m.PG(), row.id, pgdb.BrowserLeaseStatusDegraded,
				fmt.Sprintf("identity audit degraded: %d warnings", len(report.Warnings)))
			row.status = pgdb.BrowserLeaseStatusDegraded
		} else if !report.Degraded && row.status == pgdb.BrowserLeaseStatusDegraded {
			_ = setBrowserLeaseStatusOwned(s.m.PG(), row.id, pgdb.BrowserLeaseStatusActive, "identity audit is consistent again")
			row.status = pgdb.BrowserLeaseStatusActive
		}
	}
	status, _ := stack.mgr.Status(row.id)
	capabilities := session.Capabilities()
	return browserSessionJSON(map[string]any{
		"action": "open", "lease_id": row.id, "engine": row.engine, "status": row.status,
		"task_id": runInfo.TaskID, "identity": report,
		"capabilities": map[string]any{"storage_state": capabilities.StorageState},
		"resumed_from": status.ResumedFrom,
	}, false)
}

func browserSessionOpenError(err error) actool.Result {
	switch {
	case errors.Is(err, browser.ErrManagerLeaseTerminal):
		return browserSessionError("open", "the browser lease is terminal (released or expired); open a fresh one")
	case errors.Is(err, browser.ErrManagerOpenInProgress):
		return browserSessionError("open", "another open of this browser lease is in progress; retry")
	case errors.Is(err, browser.ErrSupervisorUnknownEngine):
		return browserSessionError("open", "the lease's engine is not registered on this deployment, so its session cannot start")
	case errors.Is(err, browser.ErrSupervisorNotLaunchable):
		return browserSessionError("open", "the lease's engine has no launchable process on this server (engines arrive with their deployment)")
	case errors.Is(err, browser.ErrSidecarInvalid):
		return browserSessionError("open", "the browser lease's crash custody record is invalid, so a restart was refused rather than starting a second engine beside an unknown orphan")
	case errors.Is(err, browser.ErrSupervisorLaunchFailed):
		log.Printf("[browser] session open launch failed: %v", err)
		return browserSessionError("open", "the browser engine launch failed: "+err.Error())
	default:
		return browserSessionError("open", "the browser session could not be opened")
	}
}

// browserSessionOpenFailureMarksLeaseFailed reports whether an openSession
// error means the lease never got a live engine. The lease row was acquired
// before the launch; leaving it active turns it into a permanent orphan that
// the Browser tab streams as an empty about:blank page. Marking it failed is
// honest, frees the (task, engine, profile) unique slot, and lets the next
// browser_session open acquire a fresh lease instead of reusing the corpse.
func browserSessionOpenFailureMarksLeaseFailed(err error) bool {
	return errors.Is(err, browser.ErrSupervisorLaunchFailed) ||
		errors.Is(err, browser.ErrSupervisorUnknownEngine) ||
		errors.Is(err, browser.ErrSupervisorNotLaunchable) ||
		errors.Is(err, browser.ErrSidecarInvalid)
}

func (s *Server) browserSessionOpenForAction(ctx context.Context, action string, row browserLeaseRow, stack *browserSessionStack) (browser.LiveSession, actool.Result, bool) {
	session, err := stack.openSession(ctx, row.id, browserSessionLeaseOwner)
	if err == nil {
		postRow, postFound, postErr := s.m.browserLeaseRowWhere(`WHERE id=$1`, row.id)
		// A failed lease is the crash-recovery path: Manager.OpenSession
		// restarts it from the newest checkpoint and returns a live session.
		// Only expired/released leases are terminal here; rejecting failed
		// after the restart succeeded broke the documented recovery path.
		if postErr != nil || !postFound || postRow.status == pgdb.BrowserLeaseStatusExpired || postRow.status == pgdb.BrowserLeaseStatusReleased {
			_ = stack.closeSession(ctx, row.id)
			if stack.sup != nil {
				_ = stack.sup.CloseLease(ctx, row.id)
			}
			if postErr != nil {
				return nil, browserSessionError(action, "the browser lease could not be verified after opening; the engine session was closed"), false
			}
			return nil, browserSessionError(action, "the browser lease ended while opening; open a fresh lease"), false
		}
		return session, actool.Result{}, true
	}
	if browserSessionOpenFailureMarksLeaseFailed(err) {
		detail := fmt.Sprintf("browser engine failed to start during %s; lease marked failed", action)
		if ferr := setBrowserLeaseStatusOwned(s.m.PG(), row.id, pgdb.BrowserLeaseStatusFailed, detail); ferr != nil {
			log.Printf("[browser] task %d lease %d: could not mark failed after %s launch error: %v", row.taskID, row.id, action, ferr)
		} else {
			log.Printf("[browser] task %d lease %d: engine failed to start during %s; lease marked failed", row.taskID, row.id, action)
		}
		message := "the browser engine could not start; the lease was marked failed, so call browser_session open again for a fresh lease"
		if errors.Is(err, browser.ErrSupervisorUnknownEngine) {
			message = "the lease's engine is not registered on this deployment; the lease was marked failed, so open a fresh browser_session lease"
		} else if errors.Is(err, browser.ErrSupervisorNotLaunchable) {
			message = "the lease's engine has no launchable process on this server; the lease was marked failed, so open a fresh browser_session lease"
		} else if errors.Is(err, browser.ErrSidecarInvalid) {
			message = "the browser lease's crash custody record is invalid; the lease was marked failed, so open a fresh browser_session lease"
		}
		return nil, browserSessionError(action, message), false
	}
	return nil, browserSessionOpenError(err), false
}

func positiveIDPtr(id int64) *int64 {
	if id <= 0 {
		return nil
	}
	return &id
}

// --- navigate -------------------------------------------------------------------

func (s *Server) browserSessionNavigate(ctx context.Context, runInfo agent.RunInfo, args browserSessionArgs, stack *browserSessionStack) (actool.Result, error) {
	const action = "navigate"
	row, fail, ok := s.browserSessionTaskLease(action, runInfo, args.LeaseID)
	if !ok {
		return fail, nil
	}
	if row.expiresAt != nil && !row.expiresAt.After(time.Now()) {
		return browserSessionError(action, "the browser lease has expired; open a fresh one"), nil
	}
	if row.status == pgdb.BrowserLeaseStatusAwaitingApproval {
		// The only navigate allowed while an approval is pending is a
		// download/fill request that can reach the approval flow to poll its
		// exact pending operation. Plain navigation is refused here.
		if !args.Download && len(args.Fill) == 0 {
			return browserSessionError(action,
				"a browser approval is pending for this lease; only the exact pending request may be re-invoked or status/close used"), nil
		}
	} else if gateFail, allowed := browserSessionTrafficGate(action, row, stack); !allowed {
		return gateFail, nil
	}
	gate := s.m.BrowserNavigationGate(runInfo.TaskID)
	return s.browserSessionNavigateChecked(ctx, runInfo, row, args, stack, gate)
}

func (s *Server) browserSessionNavigateChecked(ctx context.Context, runInfo agent.RunInfo, row browserLeaseRow, args browserSessionArgs, stack *browserSessionStack, gate browser.NavigationGate) (actool.Result, error) {
	const action = "navigate"
	target, err := url.Parse(strings.TrimSpace(args.URL))
	if err != nil || (target.Scheme != "http" && target.Scheme != "https") || target.Host == "" {
		return browserSessionError(action, "browser_session navigation requires an http or https URL"), nil
	}
	if args.Download && len(args.Fill) > 0 {
		return browserSessionError(action, "a download navigation cannot carry form fills; issue them as separate requests"), nil
	}

	authAction := ""
	if args.Download {
		// Downloads are asset-gate enforced first, then require explicit
		// authorization; an out-of-scope host is refused pre-request even
		// when browser_auto_approve is enabled.
		decision, err := gate.Check(ctx, target, browser.KindDownload)
		if err != nil {
			return browserSessionError(action, "the download gate is unavailable, so the request was refused"), nil
		}
		if decision.Outcome == browser.OutcomeOutOfScope {
			return browserSessionJSON(map[string]any{
				"action": action, "status": "refused", "outcome": browser.OutcomeOutOfScope,
				"host": decision.Host, "url": target.String(),
				"reason": "agent-initiated download from " + decision.Host + " is outside the task's asset scope, so the request was not sent",
			}, true)
		}
		if decision.Outcome != browser.OutcomeApprovalRequired && !decision.Allowed {
			return browserSessionError(action, "the download target has no usable host, so the request was not sent"), nil
		}
		authAction = browserSessionDownloadAction
	} else {
		decision, err := gate.Check(ctx, target, browser.KindNavigation)
		if err != nil {
			return browserSessionError(action, "the navigation gate is unavailable, so the request was refused"), nil
		}
		if !decision.Allowed {
			if decision.Outcome == browser.OutcomeOutOfScope {
				return browserSessionJSON(map[string]any{
					"action": action, "status": "refused", "outcome": browser.OutcomeOutOfScope,
					"host": decision.Host, "url": target.String(),
					"reason": "agent-initiated navigation to " + decision.Host + " is outside the task's asset scope, so the request was not sent",
				}, true)
			}
			return browserSessionError(action, "the navigation target has no usable host, so the request was not sent"), nil
		}
		if len(args.Fill) > 0 {
			authAction = browserSessionFillAction
		}
	}

	// While an approval is pending, only the exact sensitive request that
	// created it may be re-invoked (to poll its decision). A plain navigation
	// touches the target without going through the approval flow, so it is
	// refused rather than allowed to run alongside the pending request.
	if row.status == pgdb.BrowserLeaseStatusAwaitingApproval && authAction == "" {
		return browserSessionError(action,
			"a browser approval is pending for this lease; only the exact pending request may be re-invoked or status/close used"), nil
	}

	if authAction != "" {
		result, performed, done := s.browserSessionAuthorize(ctx, runInfo, row, stack, authAction, args.URL, args.Fill, args.Token)
		if done {
			return result, nil
		}
		if !performed {
			return result, nil
		}
	}

	client := s.browserSessionHTTPClient(runInfo.TaskID)
	if args.Download {
		return s.browserSessionPerformDownload(ctx, row, stack, gate, target, client)
	}
	return s.browserSessionPerformNavigation(ctx, row, stack, gate, target, client, args.Fill)
}

// browserSessionAuthorize runs the non-blocking approval protocol for one
// sensitive request:
//
//   - without a token it asks the approval flow; APPROVAL_REQUIRED carries
//     the operation id and never blocks a worker. Once a human allows the
//     pending row, the flow mints the one-use signed invocation token and
//     consumes the approval; this tool then returns APPROVED with the token
//     WITHOUT performing, so the token is a real credential the caller
//     holds.
//   - with a token it verifies the signature, expiry and lease/action
//     binding (browser.VerifyInvocationToken), requires the request to
//     match the approved one exactly, and consumes the token through the
//     stack's registry — the call-time enforcement point. A replayed or
//     mismatched token refuses typed and performs nothing.
func (s *Server) browserSessionAuthorize(ctx context.Context, runInfo agent.RunInfo, row browserLeaseRow, stack *browserSessionStack, action, requestURL string, fill map[string]string, token string) (actool.Result, bool, bool) {
	const navAction = "navigate"
	flow := s.m.browserApproval
	key := s.m.browserApprovalKey
	if flow == nil || len(key) == 0 {
		return browserSessionError(navAction, "browser approvals are not configured, so the sensitive request was refused"), false, true
	}
	// One metadata document describes this request, and its fingerprint is what
	// the human approves and what the token is bound to. Both branches below
	// must use these same values.
	metadata, _ := json.Marshal(map[string]any{
		"lease_id": row.id, "task_id": runInfo.TaskID, "url": requestURL,
		"download": action == browserSessionDownloadAction, "fill": fill,
	})
	fingerprint := browser.ApprovalRequestFingerprint(action, metadata)

	if presented := strings.TrimSpace(token); presented != "" {
		operation, ok := browser.VerifyInvocationToken(key, presented, row.id, action, fingerprint, time.Now())
		if !ok {
			return browserSessionError(navAction, "the authorization token is invalid or expired, or it was approved for a different request than this one; ask again and wait for a human approval"), false, true
		}
		stack.authMu.Lock()
		if _, consumed := stack.authConsumed[operation]; consumed {
			stack.authMu.Unlock()
			return browserSessionError(navAction, "the authorization token was already consumed by an earlier invocation and cannot be used again"), false, true
		}
		approved, have := stack.authApproved[operation]
		if !have {
			stack.authMu.Unlock()
			return browserSessionError(navAction, "the authorization token does not back an approved request on this server; ask again and wait for a human approval"), false, true
		}
		if !approved.matches(requestURL, fill) {
			stack.authMu.Unlock()
			return browserSessionError(navAction, "the request does not match the approved request for this operation; only the exact approved request may perform"), false, true
		}
		delete(stack.authApproved, operation)
		stack.authConsumed[operation] = time.Now()
		stack.pruneAuthLocked()
		stack.authMu.Unlock()
		return actool.Result{}, true, false
	}

	request := browserSessionAuthRequest{LeaseID: row.id, Action: action, URL: requestURL, Fill: fill, At: time.Now()}
	decision := flow.Authorize(ctx, row.id, action, metadata)
	switch {
	case decision.Allowed:
		// The human approved; the flow minted the one-use token and consumed
		// the approval. Learn the operation the token backs by verifying it,
		// then bind the token to the exact request that asked for it.
		operation, ok := browser.VerifyInvocationToken(key, decision.Token, row.id, action, fingerprint, time.Now())
		if !ok {
			return browserSessionError(navAction, "the approved authorization could not be verified; ask again"), false, true
		}
		stack.authMu.Lock()
		if asked, have := stack.authAsks[operation]; have && !asked.matches(requestURL, fill) {
			delete(stack.authAsks, operation)
			stack.authMu.Unlock()
			return browserSessionError(navAction, "the approved operation was asked with different arguments; only the exact asked request may perform, so ask again"), false, true
		}
		delete(stack.authAsks, operation)
		stack.authApproved[operation] = request
		stack.pruneAuthLocked()
		stack.authMu.Unlock()
		approved, _ := browserSessionJSON(map[string]any{
			"action": navAction, "status": "APPROVED", "operation_id": operation,
			"pending_action": action, "token": decision.Token,
			"expires_in": int(browser.DefaultInvocationTokenTTL.Seconds()), "lease_id": row.id,
			"note": "a human approved this exact request; re-invoke it with the token to perform it exactly once",
		}, false)
		return approved, false, true
	case decision.Outcome == browser.OutcomeApprovalRequired:
		stack.authMu.Lock()
		if asked, have := stack.authAsks[decision.OperationID]; have && !asked.matches(requestURL, fill) {
			stack.authMu.Unlock()
			return browserSessionError(navAction, "the pending approval belongs to a different request for this operation; re-invoke the exact pending request or wait for it to be decided"), false, true
		}
		if _, have := stack.authAsks[decision.OperationID]; !have {
			stack.authAsks[decision.OperationID] = request
		}
		stack.pruneAuthLocked()
		stack.authMu.Unlock()
		asking, _ := browserSessionJSON(map[string]any{
			"action": navAction, "status": "APPROVAL_REQUIRED", "operation_id": decision.OperationID,
			"pending_action": action, "lease_id": row.id,
			"note": "the request waits for a human approval on the approvals page and never blocks; re-invoke the same request to poll",
		}, true)
		return asking, false, true
	default:
		return browserSessionError(navAction, "the sensitive request was denied: "+decision.Message), false, true
	}
}

// browserSessionHTTPClient builds the top-level navigation client: the
// engine egress path (the capture proxy when recording is on, so every hop
// including off-scope redirect Locations is captured), trusting the proxy's
// CA for https, following no redirect automatically — the flow rules decide
// each hop. Connections are not kept alive: Go's HTTP client pools proxied
// plain-http sockets by proxy alone (a legal proxy pattern the capture
// proxy's per-connection upstream binding does not follow), so one fresh
// connection per request keeps every hop bound to its own target origin,
// exactly like a browser's per-origin connection pools.
func (s *Server) browserSessionHTTPClient(taskID int64) *http.Client {
	transport := &http.Transport{DisableKeepAlives: true}
	var proxyRaw, caPath string
	if s != nil && s.m != nil {
		if taskID > 0 {
			if addr, ca, ok := s.m.TaskProxy(taskID); ok && strings.TrimSpace(addr) != "" {
				proxyRaw = "http://" + strings.TrimSpace(addr)
				caPath = ca
			}
		}
		if proxyRaw == "" {
			if trafficStore := s.m.Traffic(); trafficStore != nil {
				proxyRaw = s.captureProxyURLForTask(taskID, false)
				caPath = trafficStore.CACertPath()
			}
		}
	}
	if proxyRaw != "" {
		if proxyURL, err := url.Parse(proxyRaw); err == nil {
			transport.Proxy = http.ProxyURL(proxyURL)
			if caPath != "" {
				if pem, readErr := os.ReadFile(caPath); readErr == nil {
					pool, poolErr := x509.SystemCertPool()
					if poolErr != nil {
						pool = x509.NewCertPool()
					}
					if pool.AppendCertsFromPEM(pem) {
						transport.TLSClientConfig = &tls.Config{RootCAs: pool}
					}
				}
			}
		}
	}
	return &http.Client{
		Transport: transport,
		// The preflight only needs status + headers + a short body sample to see
		// redirects/scope; a 60s budget let one slow target add 30-49s to navigate
		// (p90 32.7s live) before the engine even started loading the page.
		Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// browserSessionFetch is the resolved top-level request outcome.
type browserSessionFetch struct {
	finalURL    *url.URL
	hops        int
	statusCode  int
	contentType string
	body        []byte
}

// browserPreflightURLGuard vets each hop of the browser preflight before the
// request is sent. The asset gate decides SCOPE (is this host authorized); this
// decides REACH (does the host resolve somewhere a browser must not go). An
// in-scope name can still resolve to the operator's own network, where the
// console, the capture proxy, Postgres and cloud metadata live, and the engine
// runs in that same network namespace.
//
// netguard resolves the name and refuses loopback, private, link-local and
// metadata addresses. Resolution here and the connection later are separate, so a
// DNS-rebinding window remains - closing it needs a dial-time check, which the
// capture proxy makes impossible at this layer (the dial target is the proxy).
// Tests that drive a loopback fixture replace this.
// browserReachAllowance supplies the task-scope allowance for the reach guard: the
// host predicate and declared networks the task explicitly authorizes. Set by the
// server; nil means "no allowance" (strict netguard).
var browserReachAllowance = func(ctx context.Context) (func(string) bool, []*net.IPNet) {
	return nil, nil
}

var browserPreflightURLGuard = func(ctx context.Context, rawURL string) error {
	allowHost, allowNets := browserReachAllowance(ctx)
	if err := netguard.CheckURLScoped(rawURL, allowHost, allowNets); err != nil {
		return fmt.Errorf("the navigation target is not reachable: %w", err)
	}
	return nil
}

// browserSessionFetchResolved performs the gate-checked top-level request
// through the engine egress path, following only redirects the flow rules
// allow. A redirect target the rules refuse is NEVER requested: the loop
// stops at the hop that carried the Location header (already captured by
// the proxy) and returns the typed refusal. This is the request path the
// redirect proof runs against.
func (s *Server) browserSessionFetchResolved(ctx context.Context, gate browser.NavigationGate, target *url.URL, client *http.Client, readBody bool) (browserSessionFetch, *actool.Result, error) {
	const action = "navigate"
	current := target
	hops := 0
	for {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, current.String(), nil)
		if err != nil {
			return browserSessionFetch{}, nil, fmt.Errorf("the navigation request failed: %w", err)
		}
		requestpolicy.ApplyAssessmentUserAgent(request, "")
		if guardErr := browserPreflightURLGuard(ctx, current.String()); guardErr != nil {
			refusal := browserSessionError(action, guardErr.Error())
			return browserSessionFetch{}, &refusal, nil
		}
		resp, err := client.Do(request)
		if err != nil {
			return browserSessionFetch{}, nil, fmt.Errorf("the navigation request failed: %w", err)
		}
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			location := resp.Header.Get("Location")
			statusCode := resp.StatusCode
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			resp.Body.Close()
			if location == "" {
				// A redirect status without a Location is the final answer.
				return browserSessionFetch{finalURL: current, hops: hops, statusCode: statusCode}, nil, nil
			}
			next, err := current.Parse(location)
			if err != nil || next.Host == "" {
				refusal := browserSessionError(action, "the redirect target could not be resolved, so the navigation stopped")
				return browserSessionFetch{}, &refusal, nil
			}
			if hops >= browserSessionMaxRedirectHops {
				refusal := browserSessionError(action, "the navigation exceeded the redirect budget")
				return browserSessionFetch{}, &refusal, nil
			}
			decision, err := gate.Check(ctx, next, browser.KindRedirect)
			if err != nil {
				refusal := browserSessionError(action, "the redirect gate is unavailable, so the redirect was not followed")
				return browserSessionFetch{}, &refusal, nil
			}
			if !decision.Allowed {
				if decision.Outcome == browser.OutcomeRedirectOutOfScope {
					note := "the redirect was not followed; the Location header is captured in recorded traffic"
					if s.m.Traffic() == nil {
						note = "the redirect was not followed; traffic capture is off, so the Location header was not recorded"
					}
					refusal, _ := browserSessionJSON(map[string]any{
						"action": action, "status": "refused", "outcome": browser.OutcomeRedirectOutOfScope,
						"host": decision.Host, "from": current.String(), "url": target.String(), "status_code": statusCode,
						"reason": "the redirect target " + decision.Host + " is outside the task's scope and the flow rules, so the request to it was never sent",
						"note":   note,
					}, true)
					return browserSessionFetch{}, &refusal, nil
				}
				denied, _ := browserSessionJSON(map[string]any{
					"action": action, "status": "refused", "outcome": browser.OutcomeDenied,
					"url": target.String(), "status_code": statusCode,
					"reason": "the redirect target has no usable host, so the redirect was not followed",
				}, true)
				return browserSessionFetch{}, &denied, nil
			}
			current, hops = next, hops+1
			continue
		}
		fetch := browserSessionFetch{
			finalURL:    current,
			hops:        hops,
			statusCode:  resp.StatusCode,
			contentType: resp.Header.Get("Content-Type"),
		}
		if readBody {
			body, err := io.ReadAll(io.LimitReader(resp.Body, browserSessionMaxDownloadBytes+1))
			resp.Body.Close()
			if err != nil {
				return browserSessionFetch{}, nil, fmt.Errorf("the response body could not be read: %w", err)
			}
			if int64(len(body)) > browserSessionMaxDownloadBytes {
				refusal := browserSessionError(action, "the download exceeds the size cap")
				return browserSessionFetch{}, &refusal, nil
			}
			fetch.body = body
		} else {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			resp.Body.Close()
		}
		return fetch, nil, nil
	}
}

// browserSessionPerformNavigation loads the gate-allowed destination in the
// engine session (reattach or restart-from-checkpoint as the manager
// decides), then applies an approved form fill if one was authorized.
func (s *Server) browserSessionPerformNavigation(ctx context.Context, row browserLeaseRow, stack *browserSessionStack, gate browser.NavigationGate, target *url.URL, client *http.Client, fill map[string]string) (actool.Result, error) {
	const action = "navigate"
	session, openFail, opened := s.browserSessionOpenForAction(ctx, action, row, stack)
	if !opened {
		return openFail, nil
	}
	// Mirror the engine's authenticated cookie jar in the preflight client.
	// A cookie-dependent redirect that only the browser sees must be gated
	// BEFORE the engine starts navigating; the post-navigation check remains
	// as the final backstop for JS/meta redirects.
	preflightClient := client
	if state, stateErr := session.StorageState(ctx); stateErr == nil && len(state) > 0 {
		preflightClient = browserPreflightClientWithCookies(client, state)
	}
	fetch, refusal, err := s.browserSessionFetchResolved(ctx, gate, target, preflightClient, false)
	if refusal != nil {
		return *refusal, nil
	}
	if err != nil {
		return browserSessionError(action, err.Error()), nil
	}
	// Load the originally authorized URL in the engine, not the unauthenticated
	// preflight's final URL. The preflight HTTP client has no browser cookies,
	// so an authenticated URL commonly redirects it to /login; navigating the
	// engine there lost the authenticated page. The preflight still gates the
	// redirect chain before the engine starts, and the engine's actual final
	// URL is verified below before the navigation is reported as performed.
	if err := session.Navigate(ctx, target.String()); err != nil {
		log.Printf("[browser] task %d lease %d navigate failed: %v", row.taskID, row.id, err)
		detail := strings.TrimSpace(err.Error())
		if len(detail) > 500 {
			detail = detail[:500] + "…"
		}
		return browserSessionError(action, "the engine could not load the page, so the navigation did not complete: "+detail), nil
	}
	actualRaw, err := session.Evaluate(ctx, "location.href")
	if err != nil {
		return browserSessionError(action, "the engine did not report its final page URL, so the navigation cannot be verified"), nil
	}
	var actualHref string
	if err := json.Unmarshal(actualRaw, &actualHref); err != nil || strings.TrimSpace(actualHref) == "" {
		return browserSessionError(action, "the engine did not report a usable final page URL, so the navigation cannot be verified"), nil
	}
	actualURL, err := url.Parse(strings.TrimSpace(actualHref))
	if err != nil || actualURL.Host == "" || (actualURL.Scheme != "http" && actualURL.Scheme != "https") {
		return browserSessionError(action, "the engine reported an unusable final page URL, so the navigation cannot be verified"), nil
	}
	if actualURL.String() != target.String() {
		decision, gateErr := gate.Check(ctx, actualURL, browser.KindRedirect)
		if gateErr != nil {
			return browserSessionError(action, "the redirect gate is unavailable, so the engine's redirect was not verified"), nil
		}
		if !decision.Allowed {
			outcome := browser.OutcomeDenied
			if decision.Outcome == browser.OutcomeRedirectOutOfScope {
				outcome = browser.OutcomeRedirectOutOfScope
			}
			refusal, _ := browserSessionJSON(map[string]any{
				"action": action, "status": "refused", "outcome": outcome,
				"host": decision.Host, "from": target.String(), "url": actualURL.String(),
				"reason": "the engine followed a redirect to " + decision.Host + ", which is outside the task's scope and the flow rules; the navigation was refused",
			}, true)
			return refusal, nil
		}
	}
	fetch.finalURL = actualURL
	if actualURL.String() == target.String() {
		fetch.hops = 0
	}
	body := map[string]any{
		"action": action, "status": "performed", "outcome": browser.OutcomeAllowed,
		"lease_id": row.id, "url": target.String(), "final_url": fetch.finalURL.String(),
		"status_code": fetch.statusCode, "content_type": fetch.contentType, "hops": fetch.hops,
		"note": "subresources the page loads proceed as observations recorded in traffic and are never promoted into asset scope",
	}
	if len(fill) > 0 {
		raw, err := session.Evaluate(ctx, browserSessionFillExpression(fill))
		if err != nil {
			return browserSessionError(action, "the approved form fill could not run on the page"), nil
		}
		applied := 0
		_ = json.Unmarshal(raw, &applied)
		body["fill"] = map[string]any{"applied": applied}
	}
	if status, ok := stack.mgr.Status(row.id); ok {
		body["checkpoint_seq"] = status.LatestCheckpoint
		body["resumed_from"] = status.ResumedFrom
	} else {
		body["resumed_from"] = 0
	}
	return browserSessionJSON(body, false)
}

// browserPreflightClientWithCookies clones a no-redirect preflight client and
// loads cookies exported from the engine's storage state into its jar.
func browserPreflightClientWithCookies(base *http.Client, state []byte) *http.Client {
	if base == nil || len(state) == 0 {
		return base
	}
	cookies, err := browser.StorageStateHTTPCookies(state)
	if err != nil || len(cookies) == 0 {
		return base
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return base
	}
	for _, c := range cookies {
		host := strings.TrimPrefix(strings.TrimSpace(c.Domain), ".")
		if host == "" {
			continue
		}
		scheme := "http"
		if c.Secure {
			scheme = "https"
		}
		u := &url.URL{Scheme: scheme, Host: host, Path: c.Path}
		if u.Path == "" {
			u.Path = "/"
		}
		jar.SetCookies(u, []*http.Cookie{c})
	}
	clone := *base
	clone.Jar = jar
	return &clone
}

// browserSessionPerformDownload fetches the authorized download through the
// engine egress path and stores the payload as a SHA-addressed file under
// the lease's protected root. Only pointers leave the tool: the payload
// bytes never appear in any output.
func (s *Server) browserSessionPerformDownload(ctx context.Context, row browserLeaseRow, stack *browserSessionStack, gate browser.NavigationGate, target *url.URL, client *http.Client) (actool.Result, error) {
	const action = "navigate"
	fetch, refusal, err := s.browserSessionFetchResolved(ctx, gate, target, client, true)
	if refusal != nil {
		return *refusal, nil
	}
	if err != nil {
		return browserSessionError(action, err.Error()), nil
	}
	payload := fetch.body
	if len(payload) == 0 {
		return browserSessionError(action, "the download returned an empty body"), nil
	}
	sum := sha256.Sum256(payload)
	sha := hex.EncodeToString(sum[:])
	mime := http.DetectContentType(payload)
	if index := strings.IndexByte(mime, ';'); index >= 0 {
		mime = strings.TrimSpace(mime[:index])
	}
	downloads := filepath.Join(row.artifactRoot, "downloads")
	if err := os.MkdirAll(downloads, 0o700); err != nil {
		return browserSessionError(action, "the download could not be stored under the lease's protected root"), nil
	}
	path := filepath.Join(downloads, sha+extForMIME(mime))
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		return browserSessionError(action, "the download could not be stored under the lease's protected root"), nil
	}
	// Anchor the download to the intent node like every other artifact.
	if anchorErr := s.m.browserEvidenceAnchor(browser.Artifact{
		SHA256: sha, MIME: mime, Path: path,
		LeaseID: row.id, TaskID: row.taskID, IntentID: row.intentID,
		Source: map[string]any{"kind": "download", "engine": row.engine},
	}); anchorErr != nil {
		logBrowserAnchorFailure(anchorErr)
	}
	return browserSessionJSON(map[string]any{
		"action": action, "status": "performed", "outcome": browser.OutcomeAllowed,
		"lease_id": row.id, "url": target.String(), "final_url": fetch.finalURL.String(),
		"status_code": fetch.statusCode, "hops": fetch.hops,
		"download": map[string]any{"sha256": sha, "mime": mime, "path": path, "bytes": len(payload)},
	}, false)
}

// logBrowserAnchorFailure records anchor wiring failures server-side (the
// recorder deliberately records only "failed" without error text, because
// wiring errors are not trusted to be secret-free; the server log is).
func logBrowserAnchorFailure(err error) {
	log.Printf("[browser] evidence anchor failed: %v", err)
}

// extForMIME maps a sniffed MIME type to a download file extension.
func extForMIME(mime string) string {
	switch {
	case strings.HasPrefix(mime, "image/"):
		return ".img"
	case mime == "application/json":
		return ".json"
	case mime == "text/html":
		return ".html"
	case mime == "text/plain":
		return ".txt"
	case mime == "application/zip":
		return ".zip"
	case mime == "application/gzip":
		return ".gz"
	default:
		return ".bin"
	}
}

// browserSessionFillExpression builds the fixed form-fill expression for an
// approved fill map. The values enter as JSON string literals, so the
// expression the engine evaluates is exactly the approved fill and nothing
// else.
func browserSessionFillExpression(fill map[string]string) string {
	payload, _ := json.Marshal(map[string]any{"fields": fill})
	return "(()=>{const approvedFill=" + string(payload) +
		";let applied=0;for(const [selector,value] of Object.entries(approvedFill.fields))" +
		"{const el=document.querySelector(selector);if(!el){continue;}" +
		"const proto=el instanceof HTMLTextAreaElement?HTMLTextAreaElement.prototype:el instanceof HTMLInputElement?HTMLInputElement.prototype:null;" +
		"const desc=proto?Object.getOwnPropertyDescriptor(proto,'value'):null;" +
		"if(desc&&desc.set){desc.set.call(el,value);}else{el.value=value;}" +
		"el.dispatchEvent(new Event('input',{bubbles:true}));" +
		"el.dispatchEvent(new Event('change',{bubbles:true}));applied++;}return applied;})()"
}

// --- audit_identity / checkpoint / screenshot / har ----------------------------

func (s *Server) browserSessionAuditIdentity(ctx context.Context, runInfo agent.RunInfo, leaseID int64, stack *browserSessionStack) (actool.Result, error) {
	const action = "audit_identity"
	row, fail, ok := s.browserSessionTaskLease(action, runInfo, leaseID)
	if !ok {
		return fail, nil
	}
	if gateFail, allowed := browserSessionTrafficGate(action, row, stack); !allowed {
		return gateFail, nil
	}
	session, openFail, opened := s.browserSessionOpenForAction(ctx, action, row, stack)
	if !opened {
		return openFail, nil
	}
	report, auditErr := browser.AuditIdentity(session)
	if auditErr != nil {
		return browserSessionError(action, "the identity audit could not run"), nil
	}
	if row.status != pgdb.BrowserLeaseStatusAwaitingApproval && row.status != pgdb.BrowserLeaseStatusBlocked {
		if report.Degraded && row.status != pgdb.BrowserLeaseStatusDegraded {
			_ = setBrowserLeaseStatusOwned(s.m.PG(), row.id, pgdb.BrowserLeaseStatusDegraded,
				fmt.Sprintf("identity audit degraded: %d warnings", len(report.Warnings)))
		} else if !report.Degraded && row.status == pgdb.BrowserLeaseStatusDegraded {
			_ = setBrowserLeaseStatusOwned(s.m.PG(), row.id, pgdb.BrowserLeaseStatusActive, "identity audit is consistent again")
		}
	}
	return browserSessionJSON(map[string]any{
		"action": action, "lease_id": row.id, "identity": report,
	}, false)
}

func (s *Server) browserSessionCheckpoint(ctx context.Context, runInfo agent.RunInfo, leaseID int64, stack *browserSessionStack) (actool.Result, error) {
	const action = "checkpoint"
	row, fail, ok := s.browserSessionTaskLease(action, runInfo, leaseID)
	if !ok {
		return fail, nil
	}
	if gateFail, allowed := browserSessionTrafficGate(action, row, stack); !allowed {
		return gateFail, nil
	}
	seq, err := stack.mgr.Checkpoint(ctx, row.id)
	if err != nil {
		switch {
		case errors.Is(err, browser.ErrManagerSessionNotOpen):
			return browserSessionError(action, "the lease holds no open session, so there is nothing to checkpoint; navigate first"), nil
		case errors.Is(err, browser.ErrStorageStateUnsupported):
			return browserSessionError(action, "this engine cannot export storage state, so checkpoints are unavailable for it"), nil
		default:
			return browserSessionError(action, "the checkpoint could not be written"), nil
		}
	}
	return browserSessionJSON(map[string]any{
		"action": action, "lease_id": row.id, "checkpoint_seq": seq,
	}, false)
}

func (s *Server) browserSessionScreenshot(ctx context.Context, runInfo agent.RunInfo, leaseID int64, stack *browserSessionStack) (actool.Result, error) {
	const action = "screenshot"
	row, fail, ok := s.browserSessionTaskLease(action, runInfo, leaseID)
	if !ok {
		return fail, nil
	}
	if gateFail, allowed := browserSessionTrafficGate(action, row, stack); !allowed {
		return gateFail, nil
	}
	session, openFail, opened := s.browserSessionOpenForAction(ctx, action, row, stack)
	if !opened {
		return openFail, nil
	}
	artifact, err := stack.recorder.Capture(ctx, session, browser.CaptureScreenshot)
	if err != nil {
		return browserSessionError(action, "the screenshot could not be captured as protected evidence"), nil
	}
	return browserSessionJSON(map[string]any{
		"action": action, "lease_id": row.id,
		"artifact": map[string]any{
			"sha256": artifact.SHA256, "mime": artifact.MIME, "path": artifact.Path,
			"width": artifact.Width, "height": artifact.Height,
		},
		"anchor_status": browserManifestAnchorStatus(row.artifactRoot, artifact.SHA256),
	}, false)
}

func (s *Server) browserSessionHAR(ctx context.Context, runInfo agent.RunInfo, leaseID int64, har string, stack *browserSessionStack) (actool.Result, error) {
	const action = "har"
	row, fail, ok := s.browserSessionTaskLease(action, runInfo, leaseID)
	if !ok {
		return fail, nil
	}
	if gateFail, allowed := browserSessionTrafficGate(action, row, stack); !allowed {
		return gateFail, nil
	}
	if strings.TrimSpace(har) == "" {
		return browserSessionError(action, "har requires the externally captured HAR JSON"), nil
	}
	lease, err := s.m.PG().BrowserLeases().Recover(row.id, browserSessionLeaseOwner)
	if err != nil {
		return browserSessionError(action, "the browser lease could not be read"), nil
	}
	imported, err := stack.recorder.ImportHAR(ctx, []byte(har), lease)
	if err != nil {
		return browserSessionError(action, "the HAR could not be imported into recorded traffic"), nil
	}
	// The snapshot carries inline bodies and previews; it is programmatic
	// state, never tool output. Bodies are fetched through the traffic
	// tools by their deterministic har-<sha256> ids.
	return browserSessionJSON(map[string]any{
		"action": action, "lease_id": row.id,
		"artifact": map[string]any{
			"sha256": imported.Artifact.SHA256, "mime": imported.Artifact.MIME,
			"path": imported.Artifact.Path, "bytes": len(har),
		},
		"exchanges": imported.Exchanges, "stored": imported.Stored,
	}, false)
}

// --- pause / resume / close / status --------------------------------------------

func (s *Server) browserSessionPauseResume(ctx context.Context, runInfo agent.RunInfo, leaseID int64, pause bool) (actool.Result, error) {
	action, verb := "resume", "resumed"
	if pause {
		action, verb = "pause", "paused"
	}
	row, fail, ok := s.browserSessionTaskLease(action, runInfo, leaseID)
	if !ok {
		return fail, nil
	}
	if tk, terr := s.m.PG().BrowserTakeovers().ActiveForLease(ctx, row.id); terr != nil {
		return browserSessionError(action, "the browser takeover state could not be verified; the action was refused"), nil
	} else if tk != nil {
		return browserSessionError(action, fmt.Sprintf("browser lease %d is held by operator takeover state %s; the agent cannot %s it", row.id, tk.State, verb)), nil
	}
	switch row.status {
	case pgdb.BrowserLeaseStatusAwaitingApproval:
		// The approval flow owns this transition; pause and resume must not
		// disturb a pending approval, so they report it honestly instead.
		return browserSessionJSON(map[string]any{
			"action": action, "lease_id": row.id, "status": row.status,
			"note": "a browser approval is pending for this lease, so pause and resume leave it untouched until it is decided",
		}, false)
	case pgdb.BrowserLeaseStatusExpired, pgdb.BrowserLeaseStatusReleased, pgdb.BrowserLeaseStatusFailed:
		return browserSessionError(action, "the browser lease is "+row.status+" and cannot be "+verb), nil
	case pgdb.BrowserLeaseStatusBlocked:
		// A pause is the agent's own doing, so the agent may clear it. A lease
		// held because a human never answered an approval is not: Resolution 4
		// makes that a human decision, and letting the agent resume it would
		// turn the timeout into a self-service unlock.
		if !pause && strings.EqualFold(strings.TrimSpace(row.lastDetail), browserApprovalTimeoutDetail) {
			return browserSessionError(action,
				"the browser lease is held after an approval timed out; a human must clear it, so the agent cannot resume it"), nil
		}
	}
	status := pgdb.BrowserLeaseStatusActive
	if pause {
		status = pgdb.BrowserLeaseStatusBlocked
	}
	if status == row.status {
		return browserSessionJSON(map[string]any{
			"action": action, "lease_id": row.id, "status": row.status,
		}, false)
	}
	if err := setBrowserLeaseStatusOwned(s.m.PG(), row.id, status, verb+" by browser_session"); err != nil {
		return browserSessionError(action, "the browser lease could not be "+verb), nil
	}
	return browserSessionJSON(map[string]any{
		"action": action, "lease_id": row.id, "status": status,
	}, false)
}

func (s *Server) browserSessionClose(ctx context.Context, runInfo agent.RunInfo, leaseID int64, stack *browserSessionStack) (actool.Result, error) {
	const action = "close"
	row, fail, ok := s.browserSessionTaskLease(action, runInfo, leaseID)
	if !ok {
		return fail, nil
	}
	if tk, terr := s.m.PG().BrowserTakeovers().ActiveForLease(ctx, row.id); terr != nil {
		return browserSessionError(action, "the browser takeover state could not be verified; close was refused"), nil
	} else if tk != nil {
		return browserSessionError(action, fmt.Sprintf("browser lease %d is held by operator takeover state %s; the operator must release it before the agent can close it", row.id, tk.State)), nil
	}
	remaining := stack.removeLeaseHolder(row.id, runInfo)
	if remaining > 0 {
		return browserSessionJSON(map[string]any{
			"action": "close", "lease_id": row.id, "status": row.status, "released": false, "holders": remaining,
			"note": "other workers still hold this browser lease; the shared session stays open",
		}, false)
	}
	// Stop the engine session this process holds, then release the row.
	if err := stack.closeSession(ctx, row.id); err != nil {
		return browserSessionError(action, "the browser session could not be closed"), nil
	}
	if err := s.m.PG().BrowserLeases().Release(row.id, browserSessionLeaseOwner); err != nil {
		if errors.Is(err, pgdb.ErrBrowserLeaseNotFound) {
			return browserSessionError(action, "browser lease "+strconv.FormatInt(row.id, 10)+" is unavailable"), nil
		}
		return browserSessionError(action, "the browser lease could not be released"), nil
	}
	s.takeoverRuntime().forgetLease(row.id)
	stack.clearLeaseHolders(row.id)
	return browserSessionJSON(map[string]any{
		"action": action, "lease_id": row.id, "status": pgdb.BrowserLeaseStatusReleased,
	}, false)
}

func (s *Server) browserSessionStatus(ctx context.Context, runInfo agent.RunInfo, leaseID int64, stack *browserSessionStack) (actool.Result, error) {
	const action = "status"
	row, fail, ok := s.browserSessionResolveLease(action, runInfo, leaseID)
	if !ok {
		return fail, nil
	}
	session := map[string]any{"live": false, "pid": 0, "resumed_from": 0, "latest_checkpoint": 0}
	if status, held := stack.mgr.Status(row.id); held {
		session = map[string]any{
			"live": status.Live, "pid": status.PID,
			"resumed_from": status.ResumedFrom, "latest_checkpoint": status.LatestCheckpoint,
		}
		if status.Note != "" {
			session["note"] = status.Note
		}
	}
	artifacts, lastAnchor := browserManifestSummary(row.artifactRoot)
	takeover := map[string]any{"takeover_state": "agent_active", "takeover_operator": "", "takeover_reason": ""}
	if tk, terr := s.m.PG().BrowserTakeovers().ActiveForLease(ctx, row.id); terr != nil {
		takeover = map[string]any{"takeover_state": "unknown", "takeover_operator": "", "takeover_reason": "takeover state could not be verified"}
	} else if tk != nil {
		takeover = map[string]any{"takeover_state": tk.State, "takeover_operator": tk.Operator, "takeover_reason": tk.EndReason}
	}
	body := map[string]any{
		"action": action, "lease_id": row.id,
		"lease": map[string]any{
			"status": row.status, "awaiting_operation": row.awaiting, "engine": row.engine,
		},
		"session":  session,
		"evidence": map[string]any{"artifacts": artifacts, "last_anchor_status": lastAnchor},
	}
	for k, v := range takeover {
		body[k] = v
	}
	return browserSessionJSON(body, false)
}

// --- the evidence manifest (read-only summary) ----------------------------------

// browserManifestAnchorStatus reports the anchor status the evidence
// manifest recorded for one artifact hash.
func browserManifestAnchorStatus(root, sha string) string {
	manifest, ok := readBrowserManifest(root)
	if !ok {
		return ""
	}
	for _, record := range manifest.Artifacts {
		if record.SHA256 == sha {
			return record.AnchorStatus
		}
	}
	return ""
}

// browserManifestSummary counts the manifest's artifacts and reports the
// last anchor status.
func browserManifestSummary(root string) (int, string) {
	manifest, ok := readBrowserManifest(root)
	if !ok {
		return 0, ""
	}
	if len(manifest.Artifacts) == 0 {
		return 0, ""
	}
	return len(manifest.Artifacts), manifest.Artifacts[len(manifest.Artifacts)-1].AnchorStatus
}

type browserManifestRecord struct {
	SHA256       string `json:"sha256"`
	AnchorStatus string `json:"anchor_status"`
}

type browserManifestFile struct {
	Version   int                     `json:"version"`
	LeaseID   int64                   `json:"lease_id"`
	TaskID    int64                   `json:"task_id"`
	Artifacts []browserManifestRecord `json:"artifacts"`
}

// readBrowserManifest reads the lease's evidence manifest. A missing or
// unreadable manifest is an honest zero, never an error for the caller.
func readBrowserManifest(root string) (browserManifestFile, bool) {
	if root == "" {
		return browserManifestFile{}, false
	}
	raw, err := os.ReadFile(filepath.Join(root, "evidence", "manifest.json"))
	if err != nil {
		return browserManifestFile{}, false
	}
	var manifest browserManifestFile
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return browserManifestFile{}, false
	}
	return manifest, true
}
