package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	actool "obsidra-sdk/tool"
	"obsidra-sdk/transcript"
	"obsidra/agent"
	"obsidra/browser"
	"obsidra/config"
	pgdb "obsidra/db"
	"obsidra/egress"
	"obsidra/enrich"
	"obsidra/guard"
	"obsidra/intercept"
	"obsidra/llmrec"
	"obsidra/pathguard"
	"obsidra/traffic"
)

// Task is one engagement: a description + goal + its own exploration store,
// sharing the process-wide asset store. ID is the PG task id as a string; ExpID
// is the exploration the task owns.
type Task struct {
	ID           string `json:"id"`
	ExpID        int64  `json:"exploration_id"`
	Name         string `json:"name"` // optional task name; empty = untitled
	CategoryID   *int64 `json:"category_id,omitempty"`
	CategoryName string `json:"category_name,omitempty"`
	PinnedAt     int64  `json:"pinned_at,omitempty"`
	Description  string `json:"description"`
	Goal         string `json:"goal"`
	CreatedAt    int64  `json:"created_at"`
	CompletedAt  int64  `json:"completed_at,omitempty"` // unix seconds when it entered a terminal state; 0 = not completed
	Paused       bool   `json:"paused"`
	Queued       bool   `json:"queued"` // suspended by the concurrency cap, waiting for a free slot to auto-start; true = not started yet
	// QueuedAt is an internal Unix-nanosecond ordering key. It is deliberately
	// finer than CreatedAt so several tasks enqueued in the same second retain
	// their real FIFO order.
	QueuedAt           int64   `json:"queued_at,omitempty"`
	QueueMode          string  `json:"queue_mode,omitempty"`
	ParentRef          string  `json:"parent_ref,omitempty"`     // parent task id (recorded by orchestration spawn)
	LLMProfileID       *int64  `json:"llm_profile_id,omitempty"` // LLM profile that runs this task's planner/worker; nil = use the globally active profile
	LLMProfileIDs      []int64 `json:"llm_profile_ids,omitempty"`
	ActiveLLMProfileID *int64  `json:"active_llm_profile_id,omitempty"`
	LLMChainRevision   int64   `json:"-"`
	LLMFailoverState   string  `json:"llm_failover_state,omitempty"`
	LLMFailoverReason  string  `json:"llm_failover_reason,omitempty"`
	SourceTaskIDs      []int64 `json:"source_task_ids,omitempty"`
	CompanyIDs         []int64 `json:"company_ids,omitempty"`
	Status             string  `json:"status"` // persisted lifecycle status (done/failed/timeout are terminal; empty/other is derived from runtime state)
	// Task-level timeout (see the task-level timeout and wrap-up design doc). DeadlineAt/FirstRunAt are unix seconds, 0 = unset / not running.
	TimeoutSeconds        int      `json:"timeout_seconds"`
	NoResultSeconds       int      `json:"no_result_seconds"`
	EgressProxies         []string `json:"egress_proxies,omitempty"`
	PlanHeartbeatSeconds  int      `json:"plan_heartbeat_seconds"`            // planner heartbeat trigger interval (seconds)
	CoverageEnabled       bool     `json:"coverage_enabled"`                  // asset coverage feature switch (fixed at creation, on by default)
	AccountIdentity       string   `json:"account_identity"`                  // test-account identity fixed at creation
	ResearcherAliasFamily string   `json:"researcher_alias_family,omitempty"` // which alias family an opted-in task uses (empty = hackerone)
	// JumpHost is the task-mandatory egress path for private programs: an
	// http(s)/socks5 URL or "ssh user@host" (password sealed in JumpPasswordEnc).
	JumpHost        string                 `json:"jump_host,omitempty"`
	JumpPasswordEnc string                 `json:"-"`
	FirstRunAt      int64                  `json:"first_run_at,omitempty"`
	DeadlineAt      int64                  `json:"deadline_at,omitempty"`
	Store           *pgdb.ExplorationStore `json:"-"`
	Guard           *guard.Guard           `json:"-"`
	notify          chan struct{}
	lifecycleMu     sync.RWMutex
	llmMu           sync.RWMutex

	// pendingTriggers accumulates the concrete changes (worker done / finding) that
	// fired planning rounds since the last one consumed them. The debounce coalesces
	// a burst into one round, so several may pile up before drainTriggers() clears them.
	trigMu          sync.Mutex
	pendingTriggers []agent.TriggerEvent
}

// taskLifecycleState is an internally consistent view of the mutable task
// lifecycle and inherited-scope context. Callers must use lifecycleSnapshot and
// updateLifecycle instead of reading or writing the corresponding Task fields
// directly after the task has been published by Manager.
type taskLifecycleState struct {
	Name          string
	PinnedAt      int64
	Status        string
	Paused        bool
	Queued        bool
	QueuedAt      int64
	QueueMode     string
	CompletedAt   int64
	FirstRunAt    int64
	DeadlineAt    int64
	SourceTaskIDs []int64
	CompanyIDs    []int64
	CategoryID    *int64
	CategoryName  string
	// SV-5: Goal, TimeoutSeconds and the jump-host pair joined the guarded
	// snapshot. They were mutated/read across goroutines as bare fields
	// (goals.go, engine_timeout.go, manager metadata writes vs dto reads),
	// racing the codebase's own snapshot invariant. Post-publication
	// writers/readers on the touched paths go through these accessors;
	// construction-time field writes before publication are unchanged.
	Goal            string
	TimeoutSeconds  int
	JumpHost        string
	JumpPasswordEnc string
}

// goalText returns the task goal under the lifecycle lock (SV-5).
func (t *Task) goalText() string {
	if t == nil {
		return ""
	}
	return t.lifecycleSnapshot().Goal
}

// setGoalText replaces the task goal under the lifecycle lock (SV-5).
func (t *Task) setGoalText(goal string) {
	t.updateLifecycle(func(s *taskLifecycleState) { s.Goal = goal })
}

// timeoutSeconds returns the configured wall-clock budget under the lock.
func (t *Task) timeoutSeconds() int {
	if t == nil {
		return 0
	}
	return t.lifecycleSnapshot().TimeoutSeconds
}

// setTimeoutSeconds replaces the configured budget under the lock (SV-5).
func (t *Task) setTimeoutSeconds(seconds int) {
	t.updateLifecycle(func(s *taskLifecycleState) { s.TimeoutSeconds = seconds })
}

// jumpSnapshot returns the jump-host pair atomically under the lock (SV-5):
// readers must never observe a new host with the previous host's password.
func (t *Task) jumpSnapshot() (host, passwordEnc string) {
	if t == nil {
		return "", ""
	}
	snap := t.lifecycleSnapshot()
	return snap.JumpHost, snap.JumpPasswordEnc
}

func (t *Task) lifecycleSnapshot() taskLifecycleState {
	if t == nil {
		return taskLifecycleState{}
	}
	t.lifecycleMu.RLock()
	defer t.lifecycleMu.RUnlock()
	return t.lifecycleSnapshotLocked()
}

func (t *Task) lifecycleSnapshotLocked() taskLifecycleState {
	return taskLifecycleState{
		Name:            t.Name,
		PinnedAt:        t.PinnedAt,
		Status:          t.Status,
		Paused:          t.Paused,
		Queued:          t.Queued,
		QueuedAt:        t.QueuedAt,
		QueueMode:       t.QueueMode,
		CompletedAt:     t.CompletedAt,
		FirstRunAt:      t.FirstRunAt,
		DeadlineAt:      t.DeadlineAt,
		SourceTaskIDs:   append([]int64(nil), t.SourceTaskIDs...),
		CompanyIDs:      append([]int64(nil), t.CompanyIDs...),
		CategoryID:      cloneInt64Ptr(t.CategoryID),
		CategoryName:    t.CategoryName,
		Goal:            t.Goal,
		TimeoutSeconds:  t.TimeoutSeconds,
		JumpHost:        t.JumpHost,
		JumpPasswordEnc: t.JumpPasswordEnc,
	}
}

func (t *Task) updateLifecycle(update func(*taskLifecycleState)) {
	if t == nil || update == nil {
		return
	}
	t.lifecycleMu.Lock()
	state := t.lifecycleSnapshotLocked()
	update(&state)
	t.Name = state.Name
	t.PinnedAt = state.PinnedAt
	t.Status = state.Status
	t.Paused = state.Paused
	t.Queued = state.Queued
	t.QueuedAt = state.QueuedAt
	t.QueueMode = state.QueueMode
	t.CompletedAt = state.CompletedAt
	t.FirstRunAt = state.FirstRunAt
	t.DeadlineAt = state.DeadlineAt
	t.SourceTaskIDs = append(t.SourceTaskIDs[:0], state.SourceTaskIDs...)
	t.CompanyIDs = append(t.CompanyIDs[:0], state.CompanyIDs...)
	t.CategoryID = cloneInt64Ptr(state.CategoryID)
	t.CategoryName = state.CategoryName
	t.Goal = state.Goal
	t.TimeoutSeconds = state.TimeoutSeconds
	t.JumpHost = state.JumpHost
	t.JumpPasswordEnc = state.JumpPasswordEnc
	t.lifecycleMu.Unlock()
}

type taskLLMState struct {
	ProfileID      *int64
	ProfileIDs     []int64
	ActiveID       *int64
	ChainRevision  int64
	FailoverState  string
	FailoverReason string
}

func cloneInt64Ptr(value *int64) *int64 {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

func (t *Task) llmStateSnapshot() taskLLMState {
	t.llmMu.RLock()
	defer t.llmMu.RUnlock()
	return taskLLMState{
		ProfileID:      cloneInt64Ptr(t.LLMProfileID),
		ProfileIDs:     append(make([]int64, 0, len(t.LLMProfileIDs)), t.LLMProfileIDs...),
		ActiveID:       cloneInt64Ptr(t.ActiveLLMProfileID),
		ChainRevision:  t.LLMChainRevision,
		FailoverState:  t.LLMFailoverState,
		FailoverReason: t.LLMFailoverReason,
	}
}

func (t *Task) setLLMState(profileID, activeID *int64, profileIDs []int64, revision int64, state, reason string) bool {
	t.llmMu.Lock()
	defer t.llmMu.Unlock()
	if revision < t.LLMChainRevision {
		return false
	}
	t.LLMProfileID = cloneInt64Ptr(profileID)
	t.ActiveLLMProfileID = cloneInt64Ptr(activeID)
	t.LLMProfileIDs = append(t.LLMProfileIDs[:0], profileIDs...)
	t.LLMChainRevision = revision
	t.LLMFailoverState = state
	t.LLMFailoverReason = reason
	return true
}

// DeleteTaskOptions controls cleanup of data stored outside the task's own
// exploration graph. All options default to false for backward compatibility.
type DeleteTaskOptions struct {
	DeleteAssets     bool `json:"delete_assets"`
	DeleteTraffic    bool `json:"delete_traffic"`
	DeleteFiles      bool `json:"delete_files"`
	DeleteFindings   bool `json:"delete_findings"`
	DeleteLLMRecords bool `json:"delete_llm_records"`
}

// DeleteTaskResult makes destructive cleanup auditable to API callers.
type DeleteTaskResult struct {
	Deleted           string `json:"deleted"`
	AssetsDeleted     int64  `json:"assets_deleted"`
	AssetsDetached    int64  `json:"assets_detached"`
	TrafficDeleted    int64  `json:"traffic_deleted"`
	FilesDeleted      bool   `json:"files_deleted"`
	FindingsDeleted   int64  `json:"findings_deleted"`
	LLMRecordsDeleted int64  `json:"llm_records_deleted"`
	CleanupWarning    string `json:"cleanup_warning,omitempty"`
}

// Manager owns the PostgreSQL data source (asset graph + every task's exploration
// graph + config) and the in-memory set of task handles.
type Manager struct {
	dir         string
	pg          *pgdb.DB
	assets      *pgdb.AssetStore
	traffic     *traffic.Traffic // process-wide recording proxy (may be nil)
	jumpMu      sync.Mutex
	jumps       map[int64]*taskJump    // per-task jump-host MITM proxies
	enrich      *enrich.Engine         // engine-side asset auto-completion (DNS/HTTP)
	interceptor *intercept.Interceptor // user-configured tool-call interception rules

	companyMu sync.Mutex // serializes task/company-scope commits with live handle registration
	// taskStateMu preserves commit order between PostgreSQL lifecycle writes and
	// their in-memory mirrors. lifecycleMu makes snapshots race-free, but without
	// this outer write lock an older request could commit first and publish last.
	taskStateMu sync.Mutex
	// snapshotWG tracks best-effort end-of-task app-memory snapshots so Close
	// can let them finish before the database is closed.
	snapshotMu     sync.Mutex
	snapshotWG     sync.WaitGroup
	snapshotClosed bool
	mu             sync.RWMutex
	tasks          map[string]*Task
	active         string
	// onTaskTerminal is invoked after a task wins a terminal transition (done or
	// timeout), so per-task resources such as cloud-device leases are released
	// even when the timeout settlement path—not pause/delete—ended the task.
	// nil in tests that construct a bare Manager.
	onTaskTerminal func(taskID string)
	trafficOn      bool // traffic capture switch (off by default; settings.traffic_capture)
	llmRecOn       bool // LLM recording switch (off by default; settings.llm_record)
	// Web search switch and backend (off by default; settings.web_search_*). brave-free needs braveKey; tavily needs tavilyKey.
	// webSearchProxy is a separate egress proxy (http/https/socks5), unrelated to the MITM proxy that records traffic.
	webSearchOn      bool
	webSearchBackend string
	braveKey         string
	tavilyKey        string
	webSearchProxy   string
	// globalProxy is the egress proxy all target traffic routes through
	// (http/https/socks5, optional user:pass). Empty = direct. When traffic
	// capture is on it becomes the MITM's upstream; when capture is off it is
	// injected into agent bash env / WebFetch directly. See ProxyAddr.
	globalProxy string

	// Browser session stack (Phase 3): the approval flow and its signing key
	// are installed once by wireBrowserPolicy at construction and shared with
	// the browser_session tool path; the session stack (supervisor + session
	// manager + evidence recorder) builds lazily on the tool's first use.
	// Closing the manager shuts every supervised engine down.
	browserMu          sync.Mutex
	browserEngines     map[string]browser.Backend
	browserCfg         browserEngineConfig
	browser            *browserSessionStack
	browserApproval    *browser.ApprovalFlow
	browserApprovalKey []byte
}

// Settings keys the UI toggles at runtime.
const (
	settingTrafficCapture      = "traffic_capture"
	settingAgentTrafficBinding = "agent_traffic_binding"
	settingWebSearchOn         = "web_search_enabled"
	settingWebSearchBackend    = "web_search_backend"
	settingBraveKey            = "brave_search_api_key"
	settingTavilyKey           = "tavily_search_api_key"
	settingURLScanKey          = "urlscan_api_key"
	settingWebSearchProxy      = "web_search_proxy"
	// External recon/intel service keys the service_intel host tool reads per call.
	// shodan_api_keys and virustotal_api_keys hold comma-separated lists so a call
	// can rotate past a rejected or quota-limited key; fofa_api_key is "email:key".
	settingShodanAPIKeys     = "shodan_api_keys"
	settingVirusTotalAPIKeys = "virustotal_api_keys"
	settingSecTrailsKey      = "securitytrails_api_key"
	settingLeakIXAPIKey      = "leakix_api_key"
	settingNetlasAPIKey      = "netlas_api_key"
	settingFOFAAPIKey        = "fofa_api_key"
	// settingGlobalProxy is the global egress proxy for all target traffic
	// (http/https/socks5). Empty = direct. Distinct from web_search_proxy (which
	// only routes the search backend) and the per-profile LLM proxy.
	settingGlobalProxy = "global_proxy"
	settingWorkers     = "workers"
	settingLLMRecord   = "llm_record"
	// Target noise profile (off|quiet|balanced|aggressive; default off): stored
	// here, else OBSIDRA_EGRESS_PROFILE. Applied at startup and by PUT /api/settings.
	settingNoiseProfile = "noise_profile"
	// LLM round-robin (failover). Off by default -- when enabled, an agent using "the globally active profile" automatically
	// switches to the next profile when the current one is unavailable (out of credit / invalid key / rate limited / service error).
	// settingLLMPoolBindFallback only matters while round-robin is on: off by default, meaning an agent/task explicitly
	// bound to a profile uses only that one and fails when it fails; when on, a failing bound profile also falls back to the round-robin chain.
	settingLLMPoolOn           = "llm_pool_enabled"
	settingLLMPoolBindFallback = "llm_pool_bind_fallback"
	// Task concurrency cap: switch + limit value. Off by default; when enabled the default limit is 5 (see defaultConcurrencyLimit).
	settingConcurrencyOn    = "task_concurrency_enabled"
	settingConcurrencyLimit = "task_concurrency_limit"
	// Experimental: noa model-driven context compaction (SDK 0.4.0). Off by default -- when enabled, the four agent
	// kinds the platform runs (planner/worker/main agent/conversation) hand context compaction to noa, replacing built-in compaction.
	// Read once per run; switching only affects runs started afterwards.
	settingNoaCompaction = "noa_compaction"
	// defaultWebSearchBackend is used when web search is on but no backend was picked.
	defaultWebSearchBackend = "ddgs"
	// deepSeekWebSearchBackend borrows the active LLM profile instead of its own
	// key, so it only works on an anthropic-format profile pointed at DeepSeek.
	deepSeekWebSearchBackend = "deepseek"
	// defaultWorkers is the concurrent work-agent count when the setting is unset.
	defaultWorkers = 3
	// defaultConcurrencyLimit is the simultaneous-running-task cap when the feature
	// is enabled but no explicit limit was saved.
	defaultConcurrencyLimit = 5
)

// ConcurrencyLimit returns whether the simultaneous-running-task cap is enabled and
// its limit (default 5 when enabled but unset). limit is always >=1 when enabled.
func (m *Manager) ConcurrencyLimit() (enabled bool, limit int) {
	on, _, _ := m.pg.GetSetting(settingConcurrencyOn)
	if strings.TrimSpace(on) != "true" {
		return false, 0
	}
	limit = defaultConcurrencyLimit
	if v, ok, _ := m.pg.GetSetting(settingConcurrencyLimit); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 1 {
			limit = n
		}
	}
	return true, limit
}

// SetConcurrency persists the running-task concurrency cap. limit<1 is clamped to 1.
func (m *Manager) SetConcurrency(enabled bool, limit int) error {
	if limit < 1 {
		limit = defaultConcurrencyLimit
	}
	if err := m.pg.SetSetting(settingConcurrencyLimit, strconv.Itoa(limit)); err != nil {
		return err
	}
	return m.pg.SetSetting(settingConcurrencyOn, strconv.FormatBool(enabled))
}

// Workers returns the configured concurrent work-agent count (default 3). Read
// per-task at engine.Run, so a change applies to tasks started afterwards.
func (m *Manager) Workers() int {
	v, ok, err := m.pg.GetSetting(settingWorkers)
	if err != nil || !ok {
		return defaultWorkers
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n <= 0 {
		return defaultWorkers
	}
	return n
}

// SetWorkers persists the concurrent work-agent count. Values <=0 are rejected.
func (m *Manager) SetWorkers(n int) error {
	if n <= 0 {
		return fmt.Errorf("workers must be >0")
	}
	return m.pg.SetSetting(settingWorkers, strconv.Itoa(n))
}

// Enrich returns the asset auto-completion engine (may be nil if init failed).
func (m *Manager) Enrich() *enrich.Engine { return m.enrich }

// NewManager connects to PostgreSQL and, if proxyAddr is non-empty, starts the
// traffic-recording proxy. PostgreSQL is required (it is the single data source).
func NewManager(dir, proxyAddr string) (*Manager, error) {
	// llm_records keeps the full message list of every call, so a revealed credential
	// is otherwise re-stored on every later turn and exported with task archives. The
	// scrubber is process-wide and idempotent.
	llmrec.SetMessageRedactor(agent.RedactAccountMessages)
	// Same protection for transcripts: a Store constructed without its own redactor
	// would write a revealed credential to disk, and the process default closes that.
	transcript.SetDefaultRedactor(agent.NewAccountTranscriptRedactor().Redact)
	// Resolve the data dir to an ABSOLUTE path up front. Every data path derives
	// from it — notably the MITM CA cert, whose path is injected into worker shells
	// (SSL_CERT_FILE/CURL_CA_BUNDLE) and read by WebFetch. A relative path (the
	// default is "./data" under `go run`) only resolves when the current working
	// directory happens to match, so curl/WebFetch in a different CWD fail to load
	// the CA → TLS to the proxy breaks (curl 000 / EOF). Absolute makes it CWD-proof.
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	dsn, source, err := pgdb.DSN()
	if err != nil {
		return nil, err
	}
	log.Printf("[pg] database config source: %s", source)
	pg, err := pgdb.Open(dsn)
	if err != nil {
		return nil, err
	}
	// At-rest secret encryption is opt-in. When a master key is configured it is
	// installed before anything reads a profile, and rows written before the key
	// existed are re-sealed in place. Without one the historical plaintext
	// behavior holds, and the diagnostics endpoint reports it.
	if key, keyErr := config.MasterKey(); keyErr != nil {
		pg.Close()
		return nil, fmt.Errorf("master key: %w", keyErr)
	} else if len(key) > 0 {
		pg.SetMasterKey(key)
		if _, err := pg.EncryptPlaintextSecrets(); err != nil {
			log.Printf("[secrets] encrypt plaintext secrets: %v", err)
		}
	} else {
		log.Printf("[secrets] %s is not set; secrets are stored in plaintext", config.MasterKeyFileEnv)
	}
	egress.SetProfile(startupNoiseProfile(pg))
	if err := pg.RecoverFindingRetests(); err != nil {
		pg.Close()
		return nil, fmt.Errorf("recover finding retests: %w", err)
	}
	if err := pg.EnsureLLMRecordsTable(); err != nil {
		log.Printf("[llmrec] create table: %v", err)
	}
	if err := pg.EnsureLLMUsageTable(); err != nil {
		log.Printf("[llmusage] create table: %v", err)
	}
	m := &Manager{dir: dir, pg: pg, assets: pg.Assets(), tasks: map[string]*Task{}, jumps: map[int64]*taskJump{}, interceptor: intercept.New(pg)}
	restoredStages, purgedStages, stageErr := recoverTaskFileDeleteStages(dir, func(taskID string) (bool, error) {
		n, err := strconv.ParseInt(taskID, 10, 64)
		if err != nil || n <= 0 {
			return false, fmt.Errorf("invalid task id %q in task-delete staging journal", taskID)
		}
		task, err := pg.GetTask(n)
		if err != nil {
			return false, err
		}
		return task != nil, nil
	})
	if stageErr != nil {
		_ = pg.Close()
		return nil, fmt.Errorf("recover task file delete staging: %w", stageErr)
	}
	if restoredStages+purgedStages > 0 {
		log.Printf("[delete-staging] startup recovery: restored=%d purged=%d", restoredStages, purgedStages)
	}
	if proxyAddr != "" {
		tr, err := traffic.Open(filepath.Join(dir, "traffic"), proxyAddr)
		if err != nil {
			log.Printf("[traffic] disabled: %v", err)
		} else {
			err = tr.RecoverHostDeleteStages(func(_ int64, taskID int64) (bool, error) {
				if taskID <= 0 {
					return false, errors.New("archived traffic staging log is missing the task ID")
				}
				task, taskErr := pg.GetTask(taskID)
				if taskErr != nil {
					return false, taskErr
				}
				// Archived/permanently deleted tasks are hidden from GetTask. A
				// restored task is visible and needs the staged traffic put back.
				return task == nil, nil
			})
			if err != nil {
				_ = tr.Close()
				_ = pg.Close()
				return nil, fmt.Errorf("recover traffic delete staging: %w", err)
			}
		}
		if tr != nil {
			m.traffic = tr
			go func() {
				log.Printf("[traffic] recording proxy on %s (set HTTP_PROXY=%s + trust _ca CA)", proxyAddr, tr.ProxyAddr())
				if err := tr.Start(); err != nil {
					log.Printf("[traffic] proxy stopped: %v", err)
				}
			}()
		}
	}
	// Asset auto-completion engine (§5): HTTP probes routed through the recording
	// proxy (via m.ProxyAddr, which honors the traffic-capture toggle).
	m.trafficOn = pg.GetBool(settingTrafficCapture, false)
	// LLM recording switch (off by default). The recorder reads this flag on every call.
	m.llmRecOn = pg.GetBool(settingLLMRecord, false)
	// Load persisted web-search config (default: off, ddgs).
	m.webSearchOn = pg.GetBool(settingWebSearchOn, false)
	if v, ok, _ := pg.GetSetting(settingWebSearchBackend); ok && v != "" {
		m.webSearchBackend = v
	} else {
		m.webSearchBackend = defaultWebSearchBackend
	}
	if v, ok, _ := pg.GetSetting(settingBraveKey); ok {
		m.braveKey = v
	}
	if v, ok, _ := pg.GetSetting(settingTavilyKey); ok {
		m.tavilyKey = v
	}
	if v, ok, _ := pg.GetSetting(settingWebSearchProxy); ok {
		m.webSearchProxy = v
	}
	// Global egress proxy (default: direct). When capture is on, feed it to the
	// MITM as its upstream so recorded traffic exits through it; when capture is
	// off, ProxyAddr hands it to agents directly (bash env / WebFetch).
	if v, ok, _ := pg.GetSetting(settingGlobalProxy); ok {
		m.globalProxy = strings.TrimSpace(v)
	}
	if m.traffic != nil {
		// TR-2: do NOT enable upstream fail-open on the main recorder. When a
		// global proxy is configured, an unhealthy upstream must fail closed
		// (error), never silently dial direct from the host IP. With no proxy
		// configured, traffic dials direct anyway.
		if err := m.traffic.SetUpstreamProxy(m.globalProxy); err != nil {
			log.Printf("[proxy] global proxy %q is invalid, ignored: %v", m.globalProxy, err)
		}
	}
	m.enrich = enrich.New(m.assets, m.ProxyAddr, 4)
	// Reconcile the seeded browser MCP with the persisted capture state, so a
	// restart with capture already on keeps Playwright routed through the proxy.
	m.syncBrowserMCPProxy()
	// Register the configured browser engines before any browser_session call:
	// once the session stack starts, its engine set is fixed. A malformed
	// configuration fails startup with the field named.
	if cfg, cfgErr := browserEngineConfigFromEnv(m.dir); cfgErr != nil {
		return nil, cfgErr
	} else if cfg.configured() {
		if regErr := m.registerConfiguredEngines(cfg); regErr != nil {
			return nil, regErr
		}
		m.browserCfg = cfg
		log.Printf("[browser] engines registered: %s", strings.Join(cfg.engines, ", "))
	}
	return m, nil
}

// TrafficEnabled reports whether traffic capture is on (default off). When off,
// no proxy/traffic tools/prompt are injected into agents (nothing is recorded).
func (m *Manager) TrafficEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.trafficOn
}

// SetTrafficEnabled persists and applies the traffic-capture toggle. Callers must
// rebuild the agents (applyLLM) afterwards so the new proxy/tools/prompt take hold.
func (m *Manager) SetTrafficEnabled(on bool) error {
	if err := m.pg.SetBool(settingTrafficCapture, on); err != nil {
		return err
	}
	m.mu.Lock()
	m.trafficOn = on
	m.mu.Unlock()
	// Inject (on) or strip (off) the recording proxy + CA on the browser MCP so
	// Playwright routes through the MITM. Must run after the flag flip above, since
	// ProxyAddr/ProxyCACert honor it. putSettings rebuilds agents next (applyLLM),
	// which re-spawns the MCP with the new args/env.
	m.syncBrowserMCPProxy()
	return nil
}

// LLMRecordEnabled reports whether LLM request/response recording is on
// (off by default; settings.llm_record). The recorder consults this per call, so the
// toggle takes effect immediately without rebuilding agents.
func (m *Manager) LLMRecordEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.llmRecOn
}

// SetLLMRecordEnabled persists and applies the LLM-record toggle. Effective at
// once — no applyLLM needed, since the recorder reads the flag on every call.
func (m *Manager) SetLLMRecordEnabled(on bool) error {
	if err := m.pg.SetBool(settingLLMRecord, on); err != nil {
		return err
	}
	m.mu.Lock()
	m.llmRecOn = on
	m.mu.Unlock()
	return nil
}

// NoaCompactionEnabled reports whether the experimental noa context-compression
// mechanism is on (off by default; settings.noa_compaction). Read per agent run via the
// injected resolver, so a toggle takes effect on the next run without rebuild.
func (m *Manager) NoaCompactionEnabled() bool {
	return m.pg.GetBool(settingNoaCompaction, false)
}

// SetNoaCompaction persists the noa toggle. Effective on the next agent run —
// the resolver reads it per run, so no rebuild is needed.
func (m *Manager) SetNoaCompaction(on bool) error {
	return m.pg.SetBool(settingNoaCompaction, on)
}

// LLMPoolEnabled reports whether LLM failover ("round-robin") is on (off by default;
// settings.llm_pool_enabled). Read when the provider chain is built (applyLLM),
// so a change requires a rebuild — putSettings does that.
func (m *Manager) LLMPoolEnabled() bool {
	if m.pg == nil {
		return false
	}
	return m.pg.GetBool(settingLLMPoolOn, false)
}

// SetLLMPoolEnabled persists the failover toggle. Callers rebuild agents
// (applyLLM) afterwards so it takes effect.
func (m *Manager) SetLLMPoolEnabled(on bool) error { return m.pg.SetBool(settingLLMPoolOn, on) }

// LLMPoolBindFallback reports whether an agent/task that is BOUND to a specific
// profile still falls back to the chain when that profile fails (off by default: a binding is
// exclusive, so a failure is a failure). Only meaningful while LLMPoolEnabled.
func (m *Manager) LLMPoolBindFallback() bool {
	if m.pg == nil {
		return false
	}
	return m.pg.GetBool(settingLLMPoolBindFallback, false)
}

// SetLLMPoolBindFallback persists the bound-profile fallback toggle. Callers
// rebuild agents (applyLLM) afterwards.
func (m *Manager) SetLLMPoolBindFallback(on bool) error {
	return m.pg.SetBool(settingLLMPoolBindFallback, on)
}

// WebSearch returns the current web-search config: whether it is enabled, the
// backend ("ddgs" | "brave-free" | "tavily"), the Brave API key, the Tavily API
// key (each empty unless set), and the dedicated egress proxy (empty = direct).
func (m *Manager) WebSearch() (on bool, backend, braveKey, tavilyKey, proxy string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	backend = m.webSearchBackend
	if backend == "" {
		backend = defaultWebSearchBackend
	}
	return m.webSearchOn, backend, m.braveKey, m.tavilyKey, m.webSearchProxy
}

// WebSearchOpts returns the config as the agent-package struct the server pushes
// into each agent. Disabled when off, or when a keyed backend is selected without
// its key (so a half-configured backend never silently drops the tool at session build).
func (m *Manager) WebSearchOpts() agent.WebSearchOpts {
	on, backend, braveKey, tavilyKey, proxy := m.WebSearch()
	if on && backend == "brave-free" && strings.TrimSpace(braveKey) == "" {
		on = false
	}
	if on && backend == "tavily" && strings.TrimSpace(tavilyKey) == "" {
		on = false
	}
	o := agent.WebSearchOpts{Enabled: on, Backend: backend, BraveKey: braveKey, TavilyKey: tavilyKey, Proxy: proxy}
	if backend == deepSeekWebSearchBackend {
		o.DeepSeekBaseURL, o.DeepSeekAPIKey, o.DeepSeekModel = m.deepSeekSearchCreds()
	}
	return o
}

// deepSeekSearchCreds resolves the credentials the "deepseek" search backend
// borrows from the active LLM profile (it has no key of its own). Whether that
// profile can actually drive server-side search — DeepSeek exposes it only on
// the Anthropic-format endpoint — is deliberately NOT validated here: the UI
// states the requirement and the user decides. A profile that can't serve it
// simply fails at search time (or at the settings page's Test button), which is
// the same feedback every other backend gives for a bad key.
func (m *Manager) deepSeekSearchCreds() (baseURL, apiKey, model string) {
	p, err := m.pg.ActiveProfile()
	if err != nil || p == nil {
		return "", "", ""
	}
	return p.BaseURL, p.APIKey, p.Model
}

// SetWebSearch persists and applies the web-search settings. braveKey, tavilyKey, and
// proxy are each left untouched when nil (so toggling the switch doesn't wipe a saved
// key/proxy; pass a pointer to "" to clear). Callers must rebuild agents (applyLLM)
// afterwards so the settings take effect.
func (m *Manager) SetWebSearch(on bool, backend string, braveKey, tavilyKey, proxy *string) error {
	backend = strings.TrimSpace(backend)
	if backend == "" {
		backend = defaultWebSearchBackend
	}
	if err := m.pg.SetBool(settingWebSearchOn, on); err != nil {
		return err
	}
	if err := m.pg.SetSetting(settingWebSearchBackend, backend); err != nil {
		return err
	}
	m.mu.Lock()
	m.webSearchOn = on
	m.webSearchBackend = backend
	m.mu.Unlock()
	if braveKey != nil {
		if err := m.pg.SetSetting(settingBraveKey, *braveKey); err != nil {
			return err
		}
		m.mu.Lock()
		m.braveKey = *braveKey
		m.mu.Unlock()
	}
	if tavilyKey != nil {
		if err := m.pg.SetSetting(settingTavilyKey, *tavilyKey); err != nil {
			return err
		}
		m.mu.Lock()
		m.tavilyKey = *tavilyKey
		m.mu.Unlock()
	}
	if proxy != nil {
		p := strings.TrimSpace(*proxy)
		if err := m.pg.SetSetting(settingWebSearchProxy, p); err != nil {
			return err
		}
		m.mu.Lock()
		m.webSearchProxy = p
		m.mu.Unlock()
	}
	return nil
}

// browserMCPName is the seeded Playwright MCP whose proxy args + CA env are kept
// in sync with the traffic-capture toggle.
const browserMCPName = "browser"

// syncBrowserMCPProxy reconciles the seeded browser MCP's proxy args + CA env with
// the current traffic-capture state: capture on → route Playwright through the
// recording proxy (--proxy-server) and trust its MITM CA (NODE_EXTRA_CA_CERTS);
// capture off → strip both. Idempotent, and a no-op if the user deleted/renamed the
// MCP. Must be called WITHOUT m.mu held (ProxyAddr/ProxyCACert take the lock).
func (m *Manager) syncBrowserMCPProxy() {
	servers, err := m.pg.ListMCP()
	if err != nil {
		log.Printf("[mcp] browser proxy sync: failed to read MCP list: %v", err)
		return
	}
	var srv *pgdb.MCPServer
	for _, s := range servers {
		if s.Name == browserMCPName {
			srv = s
			break
		}
	}
	if srv == nil {
		return // user removed/renamed it — leave it alone
	}

	proxy := m.ProxyAddr()  // "" when capture off
	cert := m.ProxyCACert() // "" when capture off

	args, captureEnv := browserProxyArgs(ensureBrowserIsolatedArg(decodeStrSlice(srv.Args)), proxy, cert)
	// Keep the rest of the MCP's environment: only the capture-owned key is ours to set or clear.
	env := decodeStrMap(srv.Env)
	delete(env, "NODE_EXTRA_CA_CERTS")
	for k, v := range captureEnv {
		env[k] = v
	}
	srv.Args = encodeJSON(args)
	srv.Env = encodeJSON(env)
	if _, err := m.pg.SaveMCP(srv); err != nil {
		log.Printf("[mcp] browser proxy sync failed: %v", err)
		return
	}
	if proxy != "" {
		log.Printf("[mcp] browser MCP now uses the capture proxy %s (CA %s)", proxy, cert)
	} else {
		log.Printf("[mcp] browser MCP capture proxy config removed")
	}
}

// stripProxyArgs removes any --proxy-server/--proxy-bypass flags (both "--flag val"
// and "--flag=val" forms) so they can be re-added cleanly from current state,
// without mutating the input slice.
// browserProxyArgs derives the browser MCP arguments and env from the current capture state, so one
// place decides how the browser lane reaches the proxy and trusts it.
//
// The certificate flag is the load-bearing part: the capture proxy re-signs TLS with its own CA, and
// Chromium reads neither NODE_EXTRA_CA_CERTS nor SSL_CERT_FILE for page requests, so a lane given
// only --proxy-server fails every HTTPS navigation with net::ERR_CERT_AUTHORITY_INVALID. Verified
// against the pinned Playwright: the same page fails with that error without the flag and returns 200
// with it. With capture off both the proxy and the flag are removed, so the browser never keeps
// trusting certificates for traffic that is not being recorded.
// ensureBrowserIsolatedArg guarantees playwright-mcp runs with --isolated unless
// the operator explicitly pinned --user-data-dir. Without --isolated, concurrent
// workers collide on /root/.cache/ms-playwright-mcp/mcp-chrome-* (observed live:
// 44/49 ExecuteExtraTool crashes).
func ensureBrowserIsolatedArg(args []string) []string {
	for _, a := range args {
		if a == "--isolated" || a == "--user-data-dir" || strings.HasPrefix(a, "--user-data-dir=") {
			return args
		}
	}
	out := make([]string, 0, len(args)+1)
	out = append(out, args...)
	out = append(out, "--isolated")
	return out
}

func browserProxyArgs(args []string, proxy, cert string) ([]string, map[string]string) {
	out := stripProxyArgs(args)
	env := map[string]string{}
	if proxy == "" {
		return out, env
	}
	out = append(out, "--proxy-server", proxy, "--ignore-https-errors")
	if cert != "" {
		env["NODE_EXTRA_CA_CERTS"] = cert
	}
	return out, env
}

func stripProxyArgs(args []string) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--proxy-server" || a == "--proxy-bypass" {
			i++ // skip the following value too
			continue
		}
		if a == "--ignore-https-errors" {
			continue
		}
		if strings.HasPrefix(a, "--proxy-server=") || strings.HasPrefix(a, "--proxy-bypass=") {
			continue
		}
		out = append(out, a)
	}
	return out
}

func decodeStrSlice(raw json.RawMessage) []string {
	var out []string
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func decodeStrMap(raw json.RawMessage) map[string]string {
	out := map[string]string{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func encodeJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return b
}

// HostTools are runtime host-provided tools added to EVERY agent's base list (via
// ToolAugment); the tools table then filters them per-agent binding. Currently the
// traffic tools, gated by the global capture switch: empty when capture is off, so
// no agent gets traffic_search/traffic_get regardless of binding.
func (m *Manager) HostTools() []actool.CoreTool {
	if m.traffic == nil || !m.TrafficEnabled() {
		return nil
	}
	return m.traffic.Tools()
}

func (m *Manager) Assets() *pgdb.AssetStore  { return m.assets }
func (m *Manager) PG() *pgdb.DB              { return m.pg }
func (m *Manager) Traffic() *traffic.Traffic { return m.traffic }

// CaptureProxyAddrs returns every live target-recording proxy endpoint: the
// main recorder (which starts even when the traffic_capture toggle is off, so
// the toggle must not be used to decide whether a listener exists) plus every
// active per-task capture/jump/egress-pool proxy.
func (m *Manager) CaptureProxyAddrs() []string {
	if m == nil {
		return nil
	}
	var addrs []string
	if tr := m.Traffic(); tr != nil {
		if a := strings.TrimSpace(tr.ProxyAddr()); a != "" {
			addrs = append(addrs, a)
		}
	}
	m.jumpMu.Lock()
	for _, j := range m.jumps {
		if j == nil {
			continue
		}
		if a := strings.TrimSpace(j.addr); a != "" {
			addrs = append(addrs, a)
		}
	}
	m.jumpMu.Unlock()
	return addrs
}

// taskScopeHosts extracts the host/domain values from scope rows for policy
// teardown (TR-13). Company rows carry no domain (their hosts resolve via
// company domains at registration time); an empty result means
// ClearHostPoliciesForTask clears every host registered for the task.
func taskScopeHosts(scopes []pgdb.TaskScope) []string {
	hosts := make([]string, 0, len(scopes))
	for _, s := range scopes {
		if d := strings.TrimSpace(s.Domain); d != "" {
			hosts = append(hosts, d)
		}
	}
	return hosts
}

// clearTaskHostPoliciesFor removes one task's traffic host-policy
// registrations (local + shared registry, TR-13 teardown) for the given hosts.
func (m *Manager) clearTaskHostPoliciesFor(taskID int64, hosts []string) {
	if m == nil || m.traffic == nil || taskID <= 0 {
		return
	}
	m.traffic.ClearHostPoliciesForTask(taskID, hosts)
}

// clearTaskHostPolicies is clearTaskHostPoliciesFor with hosts resolved from
// the task's current scope rows. After the task's pg rows are deleted the
// scope list is empty and the clear falls back to all of the task's hosts —
// still correct teardown, just broader.
func (m *Manager) clearTaskHostPolicies(taskID int64) {
	if m == nil || m.traffic == nil || taskID <= 0 {
		return
	}
	var hosts []string
	if m.assets != nil {
		if scopes, err := m.assets.ListTaskScope(taskID); err == nil {
			hosts = taskScopeHosts(scopes)
		}
	}
	m.clearTaskHostPoliciesFor(taskID, hosts)
}

// ProxyAddr returns the egress proxy address agents route target traffic through:
//   - capture ON  → the recording MITM proxy (which itself exits via the global
//     proxy when one is set); agents also get its CA (see ProxyCACert).
//   - capture OFF → the global egress proxy directly (empty CA — real target
//     certs), or "" when no global proxy is set (direct, no recording).
//
// So the global proxy takes effect in both modes: at the MITM's upstream when
// capturing, in the agent's own bash env / WebFetch when not.
func (m *Manager) ProxyAddr() string {
	if m.traffic != nil && m.TrafficEnabled() {
		return m.traffic.ProxyAddr()
	}
	if m.traffic != nil {
		return m.traffic.HealthyUpstreamProxy()
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.globalProxy
}

// ProxyCACert returns the CA cert path agents must trust to verify HTTPS through
// the egress proxy. Non-empty ONLY when traffic capture is on (the MITM re-signs
// certs): the global proxy used directly (capture off) is a plain forwarder that
// preserves real target certs, so no custom CA is needed there. Its emptiness is
// also the worker's "recording off" signal (see workerSystem).
func (m *Manager) ProxyCACert() string {
	if m.traffic == nil || !m.TrafficEnabled() {
		return ""
	}
	return m.traffic.CACertPath()
}

// GlobalProxy returns the configured global egress proxy URL (empty = direct).
func (m *Manager) GlobalProxy() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.globalProxy
}

// SetGlobalProxy validates, persists and applies the global egress proxy
// (http/https/socks5, optional user:pass; empty = direct). It updates the MITM's
// upstream immediately; callers must rebuild agents (applyLLM) afterwards so the
// capture-off path (bash env / WebFetch) picks up the change too.
func (m *Manager) SetGlobalProxy(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw != "" {
		if _, err := traffic.ValidateProxyURL(raw); err != nil {
			return err
		}
	}
	if err := m.pg.SetSetting(settingGlobalProxy, raw); err != nil {
		return err
	}
	m.mu.Lock()
	m.globalProxy = raw
	m.mu.Unlock()
	if m.traffic != nil {
		if err := m.traffic.SetUpstreamProxy(raw); err != nil {
			return err
		}
	}
	// Dedicated task capture proxies are separate Traffic instances. Keep
	// their upstream in sync too; jump-host and rotating-pool proxies own
	// their own upstream and must not be overwritten here.
	m.applyGlobalProxyToDedicatedTaskProxies(raw)
	// Keep the browser MCP's egress in sync with the new global proxy too.
	m.syncBrowserMCPProxy()
	return nil
}

// applyGlobalProxyToDedicatedTaskProxies updates only the secondary proxies
// started by EnsureTaskCaptureProxy. A jump-host proxy or rotating egress pool
// sets its own upstream/picker and is deliberately excluded.
func (m *Manager) applyGlobalProxyToDedicatedTaskProxies(raw string) {
	if m == nil {
		return
	}
	m.jumpMu.Lock()
	proxies := make([]*traffic.Traffic, 0, len(m.jumps))
	for _, j := range m.jumps {
		if j != nil && j.dedicatedCapture && j.tr != nil {
			proxies = append(proxies, j.tr)
		}
	}
	m.jumpMu.Unlock()
	for _, tr := range proxies {
		if err := tr.SetUpstreamProxy(raw); err != nil {
			log.Printf("[proxy] dedicated task capture proxy upstream update failed: %v", err)
		}
	}
}

// RequeueInterruptedIntents persists the shutdown recovery: running intents of live
// tasks go back to the frontier before the process exits. See db.RequeueInterruptedIntents.
func (m *Manager) RequeueInterruptedIntents(ctx context.Context) (int64, error) {
	if m == nil || m.pg == nil {
		return 0, nil
	}
	return m.pg.RequeueInterruptedIntents(ctx)
}

func (m *Manager) Close() error {
	m.CloseJumps()
	// Stop hosted reverse jobs first: their workers are detached from tool calls
	// and a JVM/goroutine must not write cache or job manifests after shutdown.
	closeMobileReverseQueueForDir(m.dir)
	// Stop the per-app VPN relay before closing the recorder/database: its
	// connections forward through the recorder proxy and would otherwise race
	// the traffic store closing.
	closeMobileVPNRuntimeForDir(m.dir)
	// Stop enrichment first: its workers probe through the recording proxy and
	// write to the database, and Close waits for in-flight probes, so nothing
	// writes assets after the traffic store and PostgreSQL are closed.
	m.enrich.Close()
	// Stop the supervised browser engines before the stores close, so a
	// graceful shutdown leaves nothing behind (an abrupt death stays the
	// documented crash path the sidecar custody sweeps on the next start).
	m.browserMu.Lock()
	browserSessions := m.browser
	m.browserMu.Unlock()
	if browserSessions != nil {
		browserSessions.shutdown()
	}
	m.snapshotMu.Lock()
	m.snapshotClosed = true
	m.snapshotMu.Unlock()
	m.snapshotWG.Wait()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.traffic != nil {
		m.traffic.Close()
	}
	return m.pg.Close()
}

// isTerminalStatus reports whether a task status is terminal (done/failed/timeout).
// Package-local shim over db.IsTerminal so all server files share one definition.
func isTerminalStatus(status string) bool { return pgdb.IsTerminal(status) }

// unixOrZero returns t's unix seconds, or 0 when the time is nil.
func unixOrZero(t *time.Time) int64 {
	if t == nil {
		return 0
	}
	return t.Unix()
}

func unixNanoOrZero(t *time.Time) int64 {
	if t == nil {
		return 0
	}
	return t.UnixNano()
}

// taskFromPG rebuilds a live Task row. dataDir is the server's data directory
// (Manager.dir): task agents run with it as their working directory, so its
// transcript store (revealed account credentials, persisted verbatim) and its
// protected evidence subtree join the guard's protected set — both are platform
// control-plane data, not target data, and the file tools must not open them.
func taskFromPG(pt *pgdb.Task, store *pgdb.ExplorationStore, ic *intercept.Interceptor, dataDir string, assets *pgdb.AssetStore, pg *pgdb.DB) *Task {
	g := guard.NewWithInterceptor(ic)
	g.SetPathGuard(pathguard.Default(
		filepath.Join(dataDir, "transcripts"),
		filepath.Join(dataDir, "data", "protected"),
	))
	// Scope policy: WARN by default (record every out-of-scope destination, do not stall
	// the hunt), BLOCK only when the operator asks for it via the egress_scope_mode
	// setting. Hardcoded host lists were abandoned: they cannot enumerate recon services
	// and are not a security boundary — private/metadata destinations are refused at the
	// network layer instead.
	if pg != nil {
		if mode, ok, err := pg.GetSetting(egressScopeModeSetting); err == nil && ok {
			g.SetScopeMode(mode)
		}
		if ic != nil {
			g.SetPolicyLoader(func(ctx context.Context) (intercept.PolicySnapshot, error) {
				return ic.EnsureTaskGuardPolicy(ctx, strconv.FormatInt(pt.ID, 10))
			})
		}
	}
	// The RoE scope gate lives here: a declared task scope is default-deny for URL
	// egress from the shell/browser tools. Undeclared scope keeps the historical
	// permissive model (the planner declares scope early in a run).
	if assets != nil {
		g.SetExclusionCheck(func(taskID int64, host string) (bool, string, error) {
			return assets.TaskExcludesHost(taskID, host)
		})
		g.SetURLExclusionCheck(func(taskID int64, rawURL string) (bool, string, error) {
			return assets.TaskExcludesURL(taskID, rawURL)
		})
		g.SetScopeCheck(func(taskID int64, host string) (bool, bool, error) {
			declared, err := assets.TaskDeclaresScope(taskID)
			if err != nil || !declared {
				return true, declared, err
			}
			allowed, err := assets.TaskAllowsHostAuthorized(taskID, host)
			return allowed, true, err
		})
	}
	return &Task{
		ID: strconv.FormatInt(pt.ID, 10), ExpID: pt.ExplorationID,
		Name:       pt.Name,
		CategoryID: cloneInt64Ptr(pt.CategoryID), CategoryName: pt.CategoryName,
		PinnedAt:    unixOrZero(pt.PinnedAt),
		Description: pt.Description, Goal: pt.Goal, CreatedAt: pt.CreatedAt.Unix(), Paused: pt.Paused, Queued: pt.Queued,
		QueuedAt: unixNanoOrZero(pt.QueuedAt), QueueMode: pt.QueueMode,
		CompletedAt: unixOrZero(pt.CompletedAt), Status: pt.Status, ParentRef: pt.ParentRef,
		LLMProfileID:  pt.LLMProfileID,
		LLMProfileIDs: append([]int64(nil), pt.LLMProfileIDs...), ActiveLLMProfileID: pt.ActiveLLMProfileID,
		LLMChainRevision: pt.LLMChainRevision,
		LLMFailoverState: pt.LLMFailoverState, LLMFailoverReason: pt.LLMFailoverReason,
		SourceTaskIDs:  append([]int64(nil), pt.SourceTaskIDs...),
		CompanyIDs:     append([]int64(nil), pt.CompanyIDs...),
		TimeoutSeconds: pt.TimeoutSeconds, NoResultSeconds: pt.NoResultSeconds,
		EgressProxies:         pgdb.ParseEgressProxies(pt.EgressProxies),
		JumpHost:              pt.JumpHost,
		JumpPasswordEnc:       pt.JumpPasswordEnc,
		PlanHeartbeatSeconds:  pt.PlanHeartbeatSeconds,
		CoverageEnabled:       pt.CoverageEnabled,
		AccountIdentity:       pt.AccountIdentity,
		ResearcherAliasFamily: pt.AliasFamily,
		FirstRunAt:            unixOrZero(pt.FirstRunAt), DeadlineAt: unixOrZero(pt.DeadlineAt),
		Store: store, Guard: g, notify: make(chan struct{}, 1),
	}
}

// UpdateTaskMetadata changes list-only task metadata without interrupting any
// planner, main-agent, or worker call.
func (m *Manager) UpdateTaskMetadata(taskID string, patch pgdb.TaskPatch) (*Task, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return nil, nil
	}
	updated, err := m.pg.UpdateTask(id, patch)
	if err != nil || updated == nil {
		return nil, err
	}
	m.mu.RLock()
	task := m.tasks[taskID]
	m.mu.RUnlock()
	if task == nil {
		return nil, nil
	}
	// SV-5: jump host/password move under lifecycleMu with the rest of the
	// lifecycle state; the bare m.mu-guarded writes raced dto/jump readers.
	task.updateLifecycle(func(state *taskLifecycleState) {
		state.Name = updated.Name
		state.PinnedAt = unixOrZero(updated.PinnedAt)
		state.JumpHost = updated.JumpHost
		state.JumpPasswordEnc = updated.JumpPasswordEnc
	})
	return task, nil
}

// CreateTask creates a task + its exploration and makes it active.
// timeoutSeconds is the task-level wall-clock budget (0 = no limit).
func (m *Manager) CreateTask(description, goal string, llmProfileID *int64, timeoutSeconds, planHeartbeatSeconds int) (*Task, error) {
	var ids []int64
	if llmProfileID != nil {
		ids = []int64{*llmProfileID}
	}
	return m.CreateTaskWithOptions(description, goal, pgdb.TaskCreateOptions{
		LLMProfileIDs: ids, TimeoutSeconds: timeoutSeconds, PlanHeartbeatSeconds: planHeartbeatSeconds,
	})
}

func (m *Manager) CreateTaskWithOptions(description, goal string, opts pgdb.TaskCreateOptions) (*Task, error) {
	if len(opts.CompanyIDs) > 0 {
		m.companyMu.Lock()
		defer m.companyMu.Unlock()
	}
	pt, err := m.pg.CreateTaskWithOptions(description, goal, opts)
	if err != nil {
		return nil, err
	}
	t := taskFromPG(pt, m.pg.Exploration(pt.ExplorationID), m.interceptor, m.dir, m.assets, m.pg)
	m.mu.Lock()
	m.tasks[t.ID] = t
	m.active = t.ID
	m.mu.Unlock()
	return t, nil
}

// RenameTaskCategory persists a category name and refreshes every live task DTO
// that references it. taskStateMu keeps this ordered with task reassignment.
func (m *Manager) RenameTaskCategory(id int64, name string) (*pgdb.TaskCategory, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	category, err := m.pg.RenameTaskCategory(id, name)
	if err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, task := range m.tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			if state.CategoryID != nil && *state.CategoryID == id {
				state.CategoryName = category.Name
			}
		})
	}
	return category, nil
}

// DeleteTaskCategory moves all affected live tasks to the uncategorized bucket.
func (m *Manager) DeleteTaskCategory(id int64) (bool, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	deleted, err := m.pg.DeleteTaskCategory(id)
	if err != nil || !deleted {
		return deleted, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, task := range m.tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			if state.CategoryID != nil && *state.CategoryID == id {
				state.CategoryID = nil
				state.CategoryName = ""
			}
		})
	}
	return true, nil
}

// SetTaskCategory updates one live task without interrupting its runtime.
func (m *Manager) SetTaskCategory(taskID string, categoryID *int64) (*pgdb.TaskCategory, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return nil, pgdb.ErrTaskCategoryTaskNotFound
	}
	category, err := m.pg.SetTaskCategory(id, categoryID)
	if err != nil {
		return nil, err
	}
	m.mu.RLock()
	task := m.tasks[taskID]
	m.mu.RUnlock()
	if task != nil {
		task.updateLifecycle(func(state *taskLifecycleState) {
			state.CategoryID = cloneInt64Ptr(categoryID)
			state.CategoryName = ""
			if category != nil {
				state.CategoryName = category.Name
			}
		})
	}
	return category, nil
}

// SetTasksCategory applies one category change to several tasks at once. The
// database write and the in-memory refresh share taskStateMu, so a concurrent
// single-task update cannot interleave and leave a live DTO stale. The returned
// set holds the ids that were actually moved; callers report the rest as gone.
func (m *Manager) SetTasksCategory(taskIDs []string, categoryID *int64) (map[string]bool, *pgdb.TaskCategory, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	numeric := make([]int64, 0, len(taskIDs))
	for _, taskID := range taskIDs {
		id, err := strconv.ParseInt(taskID, 10, 64)
		if err != nil || id <= 0 {
			return nil, nil, pgdb.ErrTaskCategoryTaskNotFound
		}
		numeric = append(numeric, id)
	}
	updatedIDs, category, err := m.pg.SetTasksCategory(numeric, categoryID)
	if err != nil {
		return nil, nil, err
	}
	categoryName := ""
	if category != nil {
		categoryName = category.Name
	}
	updated := make(map[string]bool, len(updatedIDs))
	m.mu.RLock()
	tasks := make([]*Task, 0, len(updatedIDs))
	for _, id := range updatedIDs {
		taskID := strconv.FormatInt(id, 10)
		updated[taskID] = true
		if task := m.tasks[taskID]; task != nil {
			tasks = append(tasks, task)
		}
	}
	m.mu.RUnlock()
	for _, task := range tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			state.CategoryID = cloneInt64Ptr(categoryID)
			state.CategoryName = categoryName
		})
	}
	return updated, category, nil
}

// DeleteCompanyWithAssets keeps the database cascade and live task handles in
// one manager-level critical section. This closes the gap where a task could
// commit its company scope immediately before registration and miss the
// post-delete in-memory sweep.
func (m *Manager) DeleteCompanyWithAssets(id int64, deleteAssets bool) (int64, error) {
	m.companyMu.Lock()
	defer m.companyMu.Unlock()
	assetsDeleted, err := m.pg.Companies().DeleteCompanyWithAssets(id, deleteAssets)
	if err != nil {
		return 0, err
	}
	m.mu.Lock()
	for _, task := range m.tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			companyIDs := make([]int64, 0, len(state.CompanyIDs))
			for _, companyID := range state.CompanyIDs {
				if companyID != id {
					companyIDs = append(companyIDs, companyID)
				}
			}
			state.CompanyIDs = companyIDs
		})
	}
	m.mu.Unlock()
	return assetsDeleted, nil
}

// ReplaceTaskLLMProfiles resets a task's ordered provider chain and mirrors the
// committed state onto the live task handle. Terminal tasks are editable too —
// their main Agent conversation keeps running on the chain after the task finishes.
func (m *Manager) ReplaceTaskLLMProfiles(id string, profileIDs []int64, activeProfileID int64) (int64, error) {
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return 0, err
	}
	if err := m.pg.ReplaceTaskLLMProfiles(n, profileIDs, activeProfileID); err != nil {
		return 0, err
	}
	pt, err := m.pg.GetTask(n)
	if err != nil || pt == nil {
		return 0, err
	}
	m.mu.Lock()
	if task := m.tasks[id]; task != nil {
		task.setLLMState(pt.LLMProfileID, pt.ActiveLLMProfileID, pt.LLMProfileIDs, pt.LLMChainRevision, pt.LLMFailoverState, pt.LLMFailoverReason)
	}
	m.mu.Unlock()
	// Terminal tasks do not reopen quota-blocked intents: the task has no worker running any more, so reopening would only
	// move them from blocked to open -- where nobody executes them and the "rerun intent" precondition no longer holds,
	// so they would just become dead state. A terminal task that should keep going reruns intents / adds goals, and that path
	// re-admits the task into the running state.
	if pgdb.IsTerminal(pt.Status) {
		return 0, nil
	}
	if task, ok := m.Task(id); ok {
		reopened, reopenErr := task.Store.ReopenIntentsByBlockedReason(pgdb.IntentBlockedLLMQuota)
		if reopenErr != nil {
			var budgetErr *pgdb.BudgetExhaustedError
			if errors.As(reopenErr, &budgetErr) {
				// The profile change is already committed; a budget refusal to
				// reopen quota-blocked intents is expected and must not turn the
				// profile update into an error response. The intents stay blocked.
				log.Printf("[task] #%s: quota-blocked intents not reopened: %v", id, reopenErr)
				return 0, nil
			}
			return reopened, reopenErr
		}
		return reopened, nil
	}
	return 0, nil
}

// LoadExisting rebuilds in-memory task handles from the PG task registry.
func (m *Manager) LoadExisting() []*Task {
	pts, err := m.pg.ListTasks()
	if err != nil {
		log.Printf("[manager] reload: %v", err)
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var loaded []*Task
	for _, pt := range pts {
		id := strconv.FormatInt(pt.ID, 10)
		if _, ok := m.tasks[id]; ok {
			continue
		}
		t := taskFromPG(pt, m.pg.Exploration(pt.ExplorationID), m.interceptor, m.dir, m.assets, m.pg)
		m.tasks[id] = t
		loaded = append(loaded, t)
		seedPolicyConstraintsForTask(t) // description-only program rules reach reloaded hunts
		applyTaskPolicyRuntime(m.pg, m.assets, m.traffic, t)
	}
	if m.active == "" {
		var newest *Task
		for _, t := range m.tasks {
			if newest == nil || t.CreatedAt > newest.CreatedAt {
				newest = t
			}
		}
		if newest != nil {
			m.active = newest.ID
		}
	}
	if len(loaded) > 0 {
		log.Printf("[manager] reloaded %d task(s) from PG", len(loaded))
	}
	return loaded
}

// SetTaskPaused persists a task's paused state.
func (m *Manager) SetTaskPaused(id string, paused bool) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if err := m.pg.SetPaused(n, paused); err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Paused = paused
		})
	}
	m.mu.Unlock()
	return nil
}

// ApplyTaskAdmission atomically commits the lifecycle fields controlled by the
// concurrency scheduler. Keeping status, paused and queue metadata in one UPDATE
// prevents a failed resume from leaving a task half-revived (for example running
// but still user-paused, or dequeued without an Engine start).
//
// preservePosition applies only when the row is already queued. A repeated
// admission keeps its FIFO timestamp; a task that was explicitly paused and is
// now re-queued receives a fresh tail position.
func (m *Manager) ApplyTaskAdmission(id, expectedStatus, status string, queued bool, mode string, preservePosition bool) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if queued {
		if mode != "bootstrap" && mode != "resume" {
			return fmt.Errorf("invalid queue mode %q", mode)
		}
	} else {
		mode = ""
	}

	var queuedAt, completedAt, firstRunAt, deadlineAt sql.NullTime
	var committedMode string
	err = m.pg.QueryRow(`UPDATE tasks
	SET status=$2,
	    completed_at=CASE
	        WHEN $2 IN ('done','failed','timeout') THEN COALESCE(completed_at, now())
	        ELSE NULL
	    END,
	    paused=false,
	    paused_at=NULL,
	    active_seconds=CASE
	        WHEN $2 IN ('done','failed','timeout')
	          THEN active_seconds + COALESCE(EXTRACT(EPOCH FROM (now() - active_since)), 0)
	        ELSE active_seconds
	    END,
	    active_since=CASE
	        WHEN $2 IN ('done','failed','timeout') THEN NULL
	        ELSE COALESCE(active_since, now())
	    END,
	    queued=$3,
	    queued_at=CASE
	        WHEN NOT $3 THEN NULL
	        WHEN $5 AND queued THEN COALESCE(queued_at, now())
	        ELSE now()
	    END,
	    queue_mode=CASE
	        WHEN NOT $3 THEN ''
	        WHEN ($5 AND queued AND queue_mode='bootstrap') OR $4='bootstrap' THEN 'bootstrap'
	        ELSE 'resume'
	    END,
	    -- Every terminal state, not just timeout: a done/failed task revived with more work
	    -- used to keep the previous run's spent deadline, so StampFirstRun (idempotent by
	    -- design) left it in the past and the next worker/planner run was clamped to the
	    -- negative remainder (observed -2h) instead of the configured budget.
	    first_run_at=CASE
	        WHEN $6 IN ('done','failed','timeout') AND $2 NOT IN ('done','failed','timeout') THEN NULL
	        ELSE first_run_at
	    END,
	    deadline_at=CASE
	        WHEN $6 IN ('done','failed','timeout') AND $2 NOT IN ('done','failed','timeout') THEN NULL
	        -- A user pause freezes the timeout budget: add the paused span on resume.
	        WHEN paused AND paused_at IS NOT NULL AND deadline_at IS NOT NULL
	            THEN deadline_at + (now() - paused_at)
	        ELSE deadline_at
	    END
	WHERE id=$1 AND deleted_at IS NULL AND status=$6
	RETURNING queued_at, queue_mode, completed_at, first_run_at, deadline_at`, n, status, queued, mode, preservePosition, expectedStatus).
		Scan(&queuedAt, &committedMode, &completedAt, &firstRunAt, &deadlineAt)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("task %s lifecycle changed before admission (expected status %q)", id, expectedStatus)
	}
	if err != nil {
		return err
	}

	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Status = status
			state.Paused = false
			state.Queued = queued
			state.QueueMode = committedMode
			state.QueuedAt = 0
			if queuedAt.Valid {
				state.QueuedAt = queuedAt.Time.UnixNano()
			}
			state.CompletedAt = 0
			if completedAt.Valid {
				state.CompletedAt = completedAt.Time.Unix()
			}
			state.FirstRunAt = 0
			if firstRunAt.Valid {
				state.FirstRunAt = firstRunAt.Time.Unix()
			}
			state.DeadlineAt = 0
			if deadlineAt.Valid {
				state.DeadlineAt = deadlineAt.Time.Unix()
			}
		})
	}
	m.mu.Unlock()
	return nil
}

// ApplyTaskPause atomically removes a task from the admission queue and records
// the user pause. queue_mode is intentionally retained so resuming a never-run
// bootstrap task still performs goal decomposition, but the next enqueue receives
// a new queued_at timestamp and therefore moves to the FIFO tail.
func (m *Manager) ApplyTaskPause(id string) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	var mode string
	err = m.pg.QueryRow(`UPDATE tasks
		SET paused=true,
		    queued=false,
		    queued_at=NULL,
		    active_seconds=active_seconds + COALESCE(EXTRACT(EPOCH FROM (now() - active_since)), 0),
		    active_since=NULL,
		    paused_at=COALESCE(paused_at, now())
		WHERE id=$1 AND deleted_at IS NULL AND paused=false
		  AND status NOT IN ('done','failed','timeout')
		RETURNING COALESCE(queue_mode,'')`, n).Scan(&mode)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("task %s is unavailable for pause", id)
	}
	if err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Paused = true
			state.Queued = false
			state.QueuedAt = 0
			state.QueueMode = mode
		})
	}
	m.mu.Unlock()
	return nil
}

// EnqueueTask persists the concurrency hold and syncs the in-memory handle.
func (m *Manager) EnqueueTask(id, mode string) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if mode != "bootstrap" && mode != "resume" {
		return fmt.Errorf("invalid queue mode %q", mode)
	}
	var queuedAt time.Time
	var committedMode string
	err = m.pg.QueryRow(`UPDATE tasks
		SET queued=true,
		    queued_at=CASE WHEN queued THEN COALESCE(queued_at, now()) ELSE now() END,
		    queue_mode=CASE
		        WHEN queue_mode='bootstrap' OR $2='bootstrap' THEN 'bootstrap'
		        ELSE 'resume'
		    END
		WHERE id=$1 AND deleted_at IS NULL
		RETURNING queued_at, queue_mode`, n, mode).Scan(&queuedAt, &committedMode)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("task %s is unavailable for enqueue", id)
	}
	if err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.QueuedAt = queuedAt.UnixNano()
			state.Queued = true
			state.QueueMode = committedMode
		})
	}
	m.mu.Unlock()
	return nil
}

// DequeueTask removes the concurrency hold. clearMode=false is used when a user
// pauses a queued task so a later resume still knows whether bootstrap is needed.
func (m *Manager) DequeueTask(id string, clearMode bool) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if err := m.pg.Dequeue(n, clearMode); err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Queued = false
			state.QueuedAt = 0
			if clearMode {
				state.QueueMode = ""
			}
		})
	}
	m.mu.Unlock()
	return nil
}

// TaskStatus returns a task's current in-memory status (empty if unknown).
func (m *Manager) TaskStatus(id string) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if t := m.tasks[id]; t != nil {
		return t.lifecycleSnapshot().Status
	}
	return ""
}

// StampTaskFirstRun stamps first_run_at + deadline_at on the first real run (idempotent
// in DB) and mirrors deadline_at on the live handle. Returns the deadline unix (0 = no limit).
func (m *Manager) StampTaskFirstRun(id string) (int64, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return 0, err
	}
	m.mu.RLock()
	timeout := 0
	if t := m.tasks[id]; t != nil {
		timeout = t.timeoutSeconds()
	}
	m.mu.RUnlock()
	var dl *time.Time
	if m.pg != nil {
		dl, err = m.pg.StampFirstRun(n, timeout)
		if err != nil {
			return 0, err
		}
	}
	var dlUnix int64
	if dl != nil {
		dlUnix = dl.Unix()
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			if !pgdb.IsTerminal(state.Status) {
				state.Status = "running"
			}
			if state.FirstRunAt == 0 {
				state.FirstRunAt = time.Now().Unix()
			}
			state.DeadlineAt = dlUnix
		})
	}
	m.mu.Unlock()
	return dlUnix, nil
}

// SetTaskStatusGuarded sets a TERMINAL status only if the task isn't already terminal
// (resolves the completed↔timeout race — first terminal writer wins). Reflects the
// won status on the live handle. won=false means another terminal already stuck.
func (m *Manager) SetTaskStatusGuarded(id, status string) (won bool, err error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return false, err
	}
	won, err = m.pg.SetTerminalStatusGuarded(n, status)
	if err != nil || !won {
		return won, err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Status = status
			if state.CompletedAt == 0 {
				state.CompletedAt = time.Now().Unix()
			}
		})
	}
	m.mu.Unlock()
	if m.onTaskTerminal != nil {
		m.onTaskTerminal(id)
	}
	return true, nil
}

// SetTaskStatus persists a task's lifecycle status (e.g. "done") and reflects it
// on the in-memory handle so the derived DTO status shows it without a reload.
func (m *Manager) SetTaskStatus(id, status string) error {
	m.taskStateMu.Lock()
	locked := true
	defer func() {
		if locked {
			m.taskStateMu.Unlock()
		}
	}()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if err := m.pg.SetStatus(n, status); err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Status = status
			// Mirror the DB's completed_at stamp on the live handle so the DTO shows
			// the finish time without a reload (terminal -> stamp once; else clear).
			if pgdb.IsTerminal(status) {
				if state.CompletedAt == 0 {
					state.CompletedAt = time.Now().Unix()
				}
			} else {
				state.CompletedAt = 0
			}
		})
	}
	m.mu.Unlock()
	m.taskStateMu.Unlock()
	locked = false
	if pgdb.IsTerminal(status) && m.onTaskTerminal != nil {
		m.onTaskTerminal(id)
	}
	if pgdb.IsTerminal(status) {
		// A direct status set (operator/test lifecycle) must not mutate open
		// intents; engine settlement paths stop leftover intents before taking
		// their snapshot via finishTerminalAppSnapshot.
		m.snapshotAppResearchState(n)
	}
	return nil
}

// DeleteTask removes a task and optionally its related global data. Traffic has
// no task-id column, so related exchanges are resolved by exact hosts from the
// task's asset rows. Files are staged before the database operation; traffic is
// staged while PostgreSQL excludes asset/anchor writers. Both are restored on a
// database failure and purged only after its commit.
func (m *Manager) DeleteTask(id string, opts DeleteTaskOptions) (DeleteTaskResult, error) {
	log.Printf("[audit] task delete begin: id=%s opts=%+v", id, opts)
	result := DeleteTaskResult{Deleted: id}
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return result, err
	}
	registered, err := m.pg.GetTask(n)
	if err != nil {
		return result, err
	}
	if registered == nil {
		m.forgetTask(id, n)
		return result, nil
	}
	// Stop the task's browser engines before the lease rows cascade away: an
	// engine left running would keep the task's profile (cookies, storage
	// state) alive with nothing able to close or reap it.
	m.closeTaskEngines(context.Background(), n)

	var fileStage *taskFileDeleteStage
	if opts.DeleteFiles {
		fileStage, err = stageTaskFiles(m.dir, id, registered.ExplorationID)
		if err != nil {
			return result, err
		}
		result.FilesDeleted = fileStage.deleted
	}

	var trafficStage *traffic.HostDeleteStage
	var prepare func(pgdb.TaskDeletePreparation) error
	// Take the traffic write lock BEFORE the DB transaction. The capture writer
	// holds wmu while it waits for the asset lock, so taking the DB lock first
	// would deadlock the delete (and every asset insert behind it). The stage
	// keeps wmu until Commit/Rollback.
	trafficLockHeld := false
	if opts.DeleteTraffic && m.traffic != nil {
		m.traffic.LockHostDeletion()
		trafficLockHeld = true
		prepare = func(p pgdb.TaskDeletePreparation) error {
			if len(p.TrafficHosts) == 0 {
				return nil
			}
			stage, stageErr := m.traffic.StageDeleteHostsExactLocked(p.TrafficHosts)
			if stageErr != nil {
				// The locked stage rolls back and releases wmu on error.
				trafficLockHeld = false
				return stageErr
			}
			trafficStage = stage
			trafficLockHeld = false // the stage owns wmu until Commit/Rollback
			result.TrafficDeleted = trafficStage.Deleted()
			return nil
		}
	}

	// TR-13: capture scope hosts BEFORE the cascade deletes the scope rows,
	// so the post-commit policy clear can be host-scoped.
	var deleteScopeHosts []string
	if m.assets != nil {
		if scopes, serr := m.assets.ListTaskScope(n); serr == nil {
			deleteScopeHosts = taskScopeHosts(scopes)
		}
	}

	dbResult, err := m.pg.DeleteTaskCascadePrepared(
		n, opts.DeleteAssets, opts.DeleteFindings, opts.DeleteLLMRecords, prepare,
	)
	if trafficLockHeld {
		m.traffic.UnlockHostDeletion()
		trafficLockHeld = false
	}
	if err != nil {
		return result, rollbackTaskDelete(err, trafficStage, fileStage)
	}
	result.AssetsDeleted = dbResult.AssetsDeleted
	result.AssetsDetached = dbResult.AssetsDetached
	result.FindingsDeleted = dbResult.FindingsDeleted
	result.LLMRecordsDeleted = dbResult.LLMRecordsDeleted
	log.Printf("[audit] task delete committed in PostgreSQL: id=%s assets=%d findings=%d llm_records=%d", id, result.AssetsDeleted, result.FindingsDeleted, result.LLMRecordsDeleted)

	// TR-13: the task is gone from pg — drop its traffic host policies (the
	// Engine.StopTask that follows repeats this idempotently; covering the
	// Manager path keeps teardown correct if StopTask is ever skipped).
	m.clearTaskHostPoliciesFor(n, deleteScopeHosts)

	// PostgreSQL is now authoritative: finalize the staged external deletion and
	// forget the live task even if a final purge reports an error. Such errors are
	// typed so the HTTP layer can still tear down the task runtime instead of
	// incorrectly reviving a task whose database row is already gone.
	var finalizeErrs []error
	if trafficStage != nil {
		if err := trafficStage.Commit(); err != nil {
			finalizeErrs = append(finalizeErrs, fmt.Errorf("finalize traffic deletion: %w", err))
		}
	}
	if fileStage != nil {
		if err := fileStage.commit(); err != nil {
			finalizeErrs = append(finalizeErrs, fmt.Errorf("finalize task file deletion: %w", err))
		}
	}
	m.forgetTask(id, n)
	if err := errors.Join(finalizeErrs...); err != nil {
		return result, &taskDeleteCommittedError{err: err}
	}
	return result, nil
}

// taskDeleteCommittedError means PostgreSQL deletion succeeded but purging one
// of the recoverable staging directories failed. The task must stay deleted.
type taskDeleteCommittedError struct{ err error }

func (e *taskDeleteCommittedError) Error() string {
	return "task deletion committed; external cleanup incomplete: " + e.err.Error()
}

func (e *taskDeleteCommittedError) Unwrap() error { return e.err }

func rollbackTaskDelete(cause error, trafficStage *traffic.HostDeleteStage, fileStage *taskFileDeleteStage) error {
	errs := []error{cause}
	// Reverse the preparation order. Both restorations are attempted even if the
	// first one fails, and errors.Join preserves the original PostgreSQL error.
	if trafficStage != nil {
		if err := trafficStage.Rollback(); err != nil {
			errs = append(errs, fmt.Errorf("restore traffic after task delete failure: %w", err))
		}
	}
	if fileStage != nil {
		if err := fileStage.rollback(); err != nil {
			errs = append(errs, fmt.Errorf("restore task files after task delete failure: %w", err))
		}
	}
	return errors.Join(errs...)
}

func (m *Manager) forgetTask(id string, numericID int64) {
	m.mu.Lock()
	delete(m.tasks, id)
	for _, task := range m.tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			kept := make([]int64, 0, len(state.SourceTaskIDs))
			for _, sourceID := range state.SourceTaskIDs {
				if sourceID != numericID {
					kept = append(kept, sourceID)
				}
			}
			state.SourceTaskIDs = kept
		})
	}
	if m.active == id {
		m.active = ""
		for _, t := range m.tasks {
			m.active = t.ID
			break
		}
	}
	m.mu.Unlock()
}

type stagedTaskPath struct {
	source string
	staged string
}

const taskFileDeleteJournalName = "journal.json"

// taskFileDeleteJournal is written and fsynced before the first rename, so a
// crash at any point can be resolved on startup: if the task row still exists
// the moves are restored, and if the database delete committed the staging
// directory is purged. Paths in the journal are relative to dataDir and
// validated on recovery so a tampered journal cannot move arbitrary files.
type taskFileDeleteJournal struct {
	Version       int                      `json:"version"`
	TaskID        string                   `json:"task_id"`
	ExplorationID int64                    `json:"exploration_id"`
	Moves         []taskFileDeletePathMove `json:"moves"`
}

type taskFileDeletePathMove struct {
	Source string `json:"source"`
	Staged string `json:"staged"`
}

type taskFileDeleteStage struct {
	stageDir string
	moves    []stagedTaskPath
	deleted  bool
	done     bool
}

func validTaskStageID(id string) bool {
	if strings.TrimSpace(id) == "" || id == "." || id == ".." {
		return false
	}
	return !strings.ContainsAny(id, `/\`)
}

func validTaskStagedBasename(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	return !strings.ContainsAny(name, `/\`) && filepath.Base(name) == name
}

func taskFileMoveSourceAllowed(source, taskID string, explorationID int64) bool {
	if source != path.Clean(filepath.ToSlash(source)) || !validTaskStageID(taskID) {
		return false
	}
	switch source {
	case "tasks/" + taskID, "data/protected/tasks/" + taskID:
		return true
	}
	prefix := "transcripts/exp" + strconv.FormatInt(explorationID, 10) + "-"
	if !strings.HasPrefix(source, prefix) {
		return false
	}
	rest := strings.TrimPrefix(source, prefix)
	return rest != "" && !strings.ContainsAny(rest, `/\`) && rest != "." && rest != ".."
}

func writeTaskFileDeleteJournal(stageDir string, journal taskFileDeleteJournal) error {
	raw, err := json.Marshal(journal)
	if err != nil {
		return err
	}
	tmp := filepath.Join(stageDir, taskFileDeleteJournalName+".tmp")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, filepath.Join(stageDir, taskFileDeleteJournalName)); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	// Best effort: persist the directory entry. Some filesystems reject
	// fsync on a directory; the journal file itself is already synced.
	if d, err := os.Open(stageDir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// stageTaskFiles atomically renames the task workspace and owned transcripts to
// a same-filesystem staging directory. The trailing dash in the transcript
// prefix is significant: exploration 12 must not match exploration 123.
func stageTaskFiles(dataDir, taskID string, explorationID int64) (*taskFileDeleteStage, error) {
	if !validTaskStageID(taskID) {
		return nil, fmt.Errorf("invalid task id for file staging: %q", taskID)
	}
	stage := &taskFileDeleteStage{}
	var targets []string
	taskDir := filepath.Join(dataDir, "tasks", taskID)
	if _, err := os.Lstat(taskDir); err == nil {
		targets = append(targets, taskDir)
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	// The protected subtree holds this task's captured JavaScript bodies, browser
	// profiles (cookies, storage state), downloads and screenshots. It is not under
	// tasks/<id>, so without this a "delete the task and its files" left every
	// credential-bearing artifact on disk with no task left to explain it.
	protectedDir := filepath.Join(dataDir, "data", "protected", "tasks", taskID)
	if _, err := os.Lstat(protectedDir); err == nil {
		targets = append(targets, protectedDir)
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	transcriptDir := filepath.Join(dataDir, "transcripts")
	entries, err := os.ReadDir(transcriptDir)
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, err
		}
		entries = nil
	}
	prefix := fmt.Sprintf("exp%d-", explorationID)
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, prefix) || (!entry.IsDir() && !strings.HasSuffix(name, ".jsonl")) {
			continue
		}
		targets = append(targets, filepath.Join(transcriptDir, name))
	}
	if len(targets) == 0 {
		stage.done = true
		return stage, nil
	}

	parent := filepath.Join(dataDir, ".delete-staging")
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return nil, err
	}
	stage.stageDir, err = os.MkdirTemp(parent, "task-"+taskID+"-")
	if err != nil {
		return nil, err
	}
	journal := taskFileDeleteJournal{
		Version:       1,
		TaskID:        taskID,
		ExplorationID: explorationID,
		Moves:         make([]taskFileDeletePathMove, 0, len(targets)),
	}
	for i, source := range targets {
		stagedName := fmt.Sprintf("%d-%s", i, filepath.Base(source))
		rel, relErr := filepath.Rel(dataDir, source)
		if relErr != nil {
			_ = os.RemoveAll(stage.stageDir)
			return nil, fmt.Errorf("make journal path for %s: %w", source, relErr)
		}
		rel = filepath.ToSlash(rel)
		if !taskFileMoveSourceAllowed(rel, taskID, explorationID) {
			_ = os.RemoveAll(stage.stageDir)
			return nil, fmt.Errorf("refusing to journal unexpected task file path %q", rel)
		}
		stage.moves = append(stage.moves, stagedTaskPath{source: source, staged: filepath.Join(stage.stageDir, stagedName)})
		journal.Moves = append(journal.Moves, taskFileDeletePathMove{Source: rel, Staged: stagedName})
	}
	if err := writeTaskFileDeleteJournal(stage.stageDir, journal); err != nil {
		_ = os.RemoveAll(stage.stageDir)
		return nil, fmt.Errorf("write task delete staging journal: %w", err)
	}
	for i := range stage.moves {
		source := stage.moves[i].source
		staged := stage.moves[i].staged
		if err := os.Rename(source, staged); err != nil {
			cause := fmt.Errorf("stage task file %s: %w", source, err)
			if restoreErr := stage.rollback(); restoreErr != nil {
				return nil, errors.Join(cause, fmt.Errorf("restore partially staged task files: %w", restoreErr))
			}
			return nil, cause
		}
	}
	stage.deleted = true
	return stage, nil
}

func (s *taskFileDeleteStage) commit() error {
	if s == nil || s.done {
		return nil
	}
	err := os.RemoveAll(s.stageDir)
	s.done = true
	return err
}

func (s *taskFileDeleteStage) rollback() error {
	if s == nil || s.done {
		return nil
	}
	var errs []error
	for i := len(s.moves) - 1; i >= 0; i-- {
		move := s.moves[i]
		if _, err := os.Lstat(move.staged); err != nil {
			if os.IsNotExist(err) {
				continue // the crash/rename failure happened before this move
			}
			errs = append(errs, fmt.Errorf("inspect staged %s: %w", move.staged, err))
			continue
		}
		if _, err := os.Lstat(move.source); err == nil {
			errs = append(errs, fmt.Errorf("restore destination already exists: %s", move.source))
			continue
		} else if !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("inspect restore destination %s: %w", move.source, err))
			continue
		}
		if err := os.MkdirAll(filepath.Dir(move.source), 0o755); err != nil {
			errs = append(errs, fmt.Errorf("create restore parent for %s: %w", move.source, err))
			continue
		}
		if err := os.Rename(move.staged, move.source); err != nil {
			errs = append(errs, fmt.Errorf("restore %s: %w", move.source, err))
		}
	}
	if len(errs) == 0 && s.stageDir != "" {
		if err := os.RemoveAll(s.stageDir); err != nil {
			errs = append(errs, fmt.Errorf("remove task file stage: %w", err))
		}
	}
	s.done = true
	return errors.Join(errs...)
}

// recoverTaskFileDeleteStages reconciles leftover .delete-staging task
// directories at startup. taskExists reports whether the DB still considers
// the task live: a live task's files are restored; a deleted task's staging
// directory (which can contain cookies, browser profiles and captured JS) is
// purged. A journal that cannot be trusted/validated leaves the staging
// directory untouched and fails startup rather than guessing.
func recoverTaskFileDeleteStages(dataDir string, taskExists func(taskID string) (bool, error)) (restored, purged int, err error) {
	parent := filepath.Join(dataDir, ".delete-staging")
	entries, readErr := os.ReadDir(parent)
	if readErr != nil {
		if os.IsNotExist(readErr) {
			return 0, 0, nil
		}
		return 0, 0, fmt.Errorf("read %s: %w", parent, readErr)
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		stageDir := filepath.Join(parent, entry.Name())
		restoredOne, purgedOne, err := recoverTaskFileDeleteStage(dataDir, stageDir, entry.Name(), taskExists)
		if err != nil {
			return restored, purged, err
		}
		restored += restoredOne
		purged += purgedOne
	}
	return restored, purged, nil
}

func recoverTaskFileDeleteStage(dataDir, stageDir, dirName string, taskExists func(taskID string) (bool, error)) (restored, purged int, err error) {
	journalPath := filepath.Join(stageDir, taskFileDeleteJournalName)
	raw, readErr := os.ReadFile(journalPath)
	if readErr != nil {
		if os.IsNotExist(readErr) {
			// A crash while only the .tmp journal existed cannot have moved
			// any file yet; it is safe to remove that empty residue.
			entries, err := os.ReadDir(stageDir)
			if err == nil {
				onlyTmp := true
				for _, entry := range entries {
					if entry.Name() != taskFileDeleteJournalName+".tmp" {
						onlyTmp = false
						break
					}
				}
				if onlyTmp {
					_ = os.RemoveAll(stageDir)
					return 0, 0, nil
				}
			}
			return 0, 0, fmt.Errorf("staging directory %s has no journal; refusing to guess (inspect and restore or remove it manually)", stageDir)
		}
		return 0, 0, fmt.Errorf("read task delete staging journal %s: %w", journalPath, readErr)
	}
	var journal taskFileDeleteJournal
	if err := json.Unmarshal(raw, &journal); err != nil {
		return 0, 0, fmt.Errorf("parse task delete staging journal %s: %w", journalPath, err)
	}
	if journal.Version != 1 || journal.ExplorationID < 0 || !validTaskStageID(journal.TaskID) ||
		!strings.HasPrefix(dirName, "task-"+journal.TaskID+"-") || len(journal.Moves) == 0 {
		return 0, 0, fmt.Errorf("invalid task delete staging journal %s: unsupported version, task id, or directory name", journalPath)
	}
	seenStaged := make(map[string]bool, len(journal.Moves))
	for _, move := range journal.Moves {
		if !validTaskStagedBasename(move.Staged) || seenStaged[move.Staged] ||
			!taskFileMoveSourceAllowed(move.Source, journal.TaskID, journal.ExplorationID) {
			return 0, 0, fmt.Errorf("invalid task delete staging journal %s: unsafe or invalid move %q -> %q", journalPath, move.Source, move.Staged)
		}
		seenStaged[move.Staged] = true
	}
	if taskExists == nil {
		return 0, 0, errors.New("task delete staging recovery needs a task lookup")
	}
	live, err := taskExists(journal.TaskID)
	if err != nil {
		return 0, 0, fmt.Errorf("look up task %s for delete staging recovery: %w", journal.TaskID, err)
	}
	if live {
		for i := len(journal.Moves) - 1; i >= 0; i-- {
			move := journal.Moves[i]
			staged := filepath.Join(stageDir, move.Staged)
			if _, err := os.Lstat(staged); err != nil {
				if os.IsNotExist(err) {
					continue // not renamed before the crash, or already restored
				}
				return 0, 0, fmt.Errorf("inspect staged %s: %w", staged, err)
			}
			source := filepath.Join(dataDir, filepath.FromSlash(move.Source))
			if _, err := os.Lstat(source); err == nil {
				return 0, 0, fmt.Errorf("cannot restore staged %s: destination %s already exists; staging preserved at %s", staged, source, stageDir)
			} else if !os.IsNotExist(err) {
				return 0, 0, fmt.Errorf("inspect restore destination %s: %w", source, err)
			}
			if err := os.MkdirAll(filepath.Dir(source), 0o755); err != nil {
				return 0, 0, fmt.Errorf("create restore parent for %s: %w", source, err)
			}
			if err := os.Rename(staged, source); err != nil {
				return 0, 0, fmt.Errorf("restore %s from %s: %w", source, staged, err)
			}
		}
		if err := os.RemoveAll(stageDir); err != nil {
			return 0, 0, fmt.Errorf("remove restored task delete stage %s: %w", stageDir, err)
		}
		log.Printf("[delete-staging] restored staged task files for live task %s", journal.TaskID)
		return 1, 0, nil
	}
	if err := os.RemoveAll(stageDir); err != nil {
		return 0, 0, fmt.Errorf("purge task delete stage %s for deleted task %s: %w", stageDir, journal.TaskID, err)
	}
	log.Printf("[delete-staging] purged staged files for deleted task %s", journal.TaskID)
	return 0, 1, nil
}

// deleteTaskFiles retains the standalone helper contract used by focused tests.
func deleteTaskFiles(dataDir, taskID string, explorationID int64) (bool, error) {
	stage, err := stageTaskFiles(dataDir, taskID, explorationID)
	if err != nil {
		return false, err
	}
	deleted := stage.deleted
	if err := stage.commit(); err != nil {
		return deleted, err
	}
	return deleted, nil
}

func (m *Manager) Task(id string) (*Task, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	t, ok := m.tasks[id]
	return t, ok
}

// RunningTasks snapshots non-terminal tasks for periodic sweeps (the reviewer
// auto-fire filters paused/queued tasks itself). Terminal = done/failed/timeout
// per isTerminalStatus.
func (m *Manager) RunningTasks() []*Task {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Task, 0, len(m.tasks))
	for _, t := range m.tasks {
		if t != nil && !isTerminalStatus(t.Status) {
			out = append(out, t)
		}
	}
	return out
}

// ActiveTask returns the currently active task (or nil).
func (m *Manager) ActiveTask() *Task {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.active == "" {
		return nil
	}
	return m.tasks[m.active]
}

// SetActive switches the active task. Returns false if the id is unknown.
func (m *Manager) SetActive(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.tasks[id]; !ok {
		return false
	}
	m.active = id
	return true
}

func (m *Manager) ResolveTask(id string) *Task {
	if id == "" || id == "active" {
		return m.ActiveTask()
	}
	t, _ := m.Task(id)
	return t
}

func (m *Manager) List() []*Task {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Task, 0, len(m.tasks))
	for _, t := range m.tasks {
		out = append(out, t)
	}
	// Pinned tasks first, ordered by pin time descending within the group; normal tasks by id descending. m.tasks is a map,
	// so it must be re-sorted on every poll, while id gives tasks created in the same instant a stable and unique tiebreaker.
	sort.Slice(out, func(i, j int) bool {
		iState := out[i].lifecycleSnapshot()
		jState := out[j].lifecycleSnapshot()
		if (iState.PinnedAt > 0) != (jState.PinnedAt > 0) {
			return iState.PinnedAt > 0
		}
		if iState.PinnedAt != jState.PinnedAt {
			return iState.PinnedAt > jState.PinnedAt
		}
		ai, _ := strconv.ParseInt(out[i].ID, 10, 64)
		aj, _ := strconv.ParseInt(out[j].ID, 10, 64)
		return ai > aj
	})
	return out
}

// Notify signals that the asset/exploration graph changed (debounced consumer
// wakes the planner). Non-blocking.
func (t *Task) Notify() {
	select {
	case t.notify <- struct{}{}:
	default:
	}
}

// NotifyDone is Notify plus a hint: a worker just finished intentID and that is
// what triggered this wake-up. The planner reads the accumulated triggers next
// round so it can spell out which intent finished (+ its output). Events pile up
// (debounce) until the round drains them via drainTriggers.
func (t *Task) NotifyDone(intentID int64) {
	if intentID > 0 {
		t.trigMu.Lock()
		t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "done", IntentID: intentID})
		t.trigMu.Unlock()
	}
	t.Notify()
}

// NotifyFinding records that a worker reported a finding on intentID (summary),
// then wakes the planner — so the round spells out which intent found what.
func (t *Task) NotifyFinding(intentID int64, summary string) {
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "finding", IntentID: intentID, Detail: summary})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyGoal records that one OR MORE goals were added in a single set_goals call —
// by the human via the main agent — then wakes the planner, so the next round spells
// out "a human added N goals: ..." instead of the planner having to spot new open goals in
// the overview. One call -> one trigger event (a batched set_goals counts as one, not one per goal).
// The event survives an early-returning terminal round (drain happens after the gate),
// so a set_goals that revives a done task still surfaces it once the task is running.
func (t *Task) NotifyGoal(texts []string) {
	if len(texts) == 0 {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "goal", Goals: texts})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyHint records that one OR MORE hints were added in a single add_hint call —
// by the human via the main agent, or by cross-task orchestration — then wakes the
// planner, so the next round is told "a human added N strategic hints: ..." and looks at them
// directly instead of having to spot the new hint folded into the graph overview.
// One call → one trigger event (a batched add_hint counts as one, not one per hint).
func (t *Task) NotifyHint(texts []string) {
	if len(texts) == 0 {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "hint", Hints: texts})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyGoalDeleted records that the human deleted a goal (via the overview's goal management), then
// wakes the planner so the next round spells out which goal was removed. The event
// survives an early-returning terminal round (drain happens after the gate).
func (t *Task) NotifyGoalDeleted(text string) {
	text = strings.TrimSpace(text)
	if text == "" {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "goal_deleted", Detail: text})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyGoalEdited records that the human edited a goal (via the overview's goal management), then wakes
// the planner so the next round spells out the old→new change. The event survives an
// early-returning terminal round (drain happens after the gate).
func (t *Task) NotifyGoalEdited(oldText, newText string) {
	oldText, newText = strings.TrimSpace(oldText), strings.TrimSpace(newText)
	if newText == "" {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "goal_edited", OldGoal: oldText, NewGoal: newText})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyCancelled records that the human deleted intentID (reason = deletion reason), then
// wakes the planner so the next round spells out which intent was removed and why.
// summary is the intent's text captured before deletion — needed for hard delete,
// where the node is gone by the time the planner reads the trigger. Applies to both
// soft (state='deleted') and hard (physical cascade) delete.
func (t *Task) NotifyCancelled(intentID int64, summary, reason string) {
	if intentID > 0 {
		t.trigMu.Lock()
		t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "cancelled", IntentID: intentID, Summary: summary, Detail: reason})
		t.trigMu.Unlock()
	}
	t.Notify()
}

// drainTriggers returns and clears the trigger events accumulated since the last round.
func (t *Task) drainTriggers() []agent.TriggerEvent {
	t.trigMu.Lock()
	defer t.trigMu.Unlock()
	ev := t.pendingTriggers
	t.pendingTriggers = nil
	return ev
}

// DataDir returns the filesystem root the platform stages task artifacts under. It is the
// container side of a bind mount whose host side is shared with the device agent, so APK
// paths are passed to the agent as data-root-relative paths.
func (m *Manager) DataDir() string { return m.dir }
