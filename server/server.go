package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/pprof"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"obsidra-sdk/llm"
	actool "obsidra-sdk/tool"
	"obsidra-sdk/transcript"
	"obsidra/account"
	"obsidra/agent"
	"obsidra/archivestore"
	"obsidra/browserapi"
	"obsidra/db"
	"obsidra/egress"
	"obsidra/intercept"
	"obsidra/llmpolicy"
	"obsidra/llmpool"
	"obsidra/llmrec"
	"obsidra/report"
	"obsidra/traffic"
)

// BuildVersion is the backend application version, injected from cmd/obsidra at
// startup (which in turn gets it from -ldflags "-X main.version=<tag>").
// Defaults to "dev" for local builds. Exposed to the frontend via GET /api/health.
var BuildVersion = "dev"

// Server exposes the Obsidra backend over a JSON HTTP API for the shadcn/ui
// frontend.
type Server struct {
	goalSeedMus   sync.Map  // expID -> *sync.Mutex: one goal-seeding writer per exploration (the DB claim row is the cross-process single-writer guarantee; a process-global lock held across LLM decomposition starved every other task's seeding)
	priceFeedOnce sync.Once // one daily model-price refresh goroutine per process
	m             *Manager
	engine        *Engine
	ctx           context.Context
	// reviewerTestProvider is a test seam for the single autonomous reviewer;
	// production leaves it nil and resolves the task/global provider normally.
	reviewerTestProvider llm.Provider
	// criticChallengeFn is an optional model-backed critic hook (tests/admin);
	// nil resolves the task's active LLM profile or global provider; operator
	// shadow mode falls back to the deterministic classifier when none exists.
	criticChallengeFn criticChallengeFn
	// reviewerRunMu serializes reviewer runs (auto + manual) so two calls for a
	// task cannot both validate against the same pre-call dedupe snapshot.
	reviewerRunMu sync.Mutex

	skillDir string       // root directory for skill subdirectories
	jwtKey   []byte       // HS256 signing key loaded from / generated into dataDir/jwt.key
	jumpKey  []byte       // at-rest key for per-task jump-host SSH passwords
	login    loginLimiter // per-IP failed-login throttle for the unauthenticated login endpoint
	// pwdLimit mirrors login for POST /api/auth/change-password: a valid
	// session must not get unlimited guesses at the current password.
	pwdLimit loginLimiter
	// trustedProxies (OBSIDRA_TRUSTED_PROXIES) are the only peers whose
	// X-Forwarded-For the auth limiters read; see clientIP. Empty = trust none.
	trustedProxies []netip.Prefix
	// setupToken guards first-run password setup from non-loopback callers; it is
	// minted once and printed to the server console (stderr only) while the
	// admin password is unset.
	setupToken string

	// concMu serializes concurrency-cap decisions (admission + reconcile) so a
	// scheduler tick and an HTTP settings change / task creation can't both count
	// free slots off the same snapshot and over-promote past the limit.
	concMu sync.Mutex

	// browser takeover runtime: per-lease operation locks and active stream
	// counts; initialized lazily by takeoverRuntime().
	takeoverOnce sync.Once
	takeoverRT   *browserTakeoverRuntime

	// Self-hosted Browser API (accounts, profiles, CDP gateway). Initialized
	// lazily because most deployments never expose the gateway listener.
	browserAPIMu sync.Mutex
	browserAPI   *browserapi.Service

	cfgMu     sync.Mutex
	chatAgent *agent.ChatAgent // conversational runner for the chat page; nil w/o LLM
	// llmProv is the fully-decorated global provider (recorder + failover chain)
	// installed by applyLLM. Task routers use it after an explicit chain is cleared.
	llmProv   llm.Provider
	llmDirect llm.Provider // concrete global provider, before any failover pool
	llmCfg    agent.Config // current LLM config (key not exposed)
	llmOn     bool
	llmProf   string // active LLM profile name (for llmrec tagging)

	// chatBusy guards the per-task main-agent run: the chat handler launches the
	// agent on the server's background ctx (not the request ctx) and returns
	// immediately, so a page reload / proxy timeout can't abort a live run. This
	// map serializes turns per task — one main-agent run at a time per task, so
	// concurrent messages don't corrupt the shared exp<id>-main transcript.
	chatMu   sync.Mutex
	chatBusy map[string]bool

	// oobDNS is the running out-of-band DNS collaborator (nil = not started); the
	// address is what the settings page and the DNS guidance report.
	oobDNSMu   sync.Mutex
	oobDNS     *oobDNS
	oobDNSAddr string

	// huntMemoryGCInterval overrides the reaper cadence in tests; 0 = the package default.
	huntMemoryGCInterval time.Duration
	// llmRecordsGCInterval overrides the llm_records reaper cadence in tests.
	llmRecordsGCInterval time.Duration
	// chatCancel holds the cancel func for each in-flight conversation run (keyed by
	// convBusyKey), so a manual stop can abort JUST that session's agent run. Set/
	// cleared alongside chatBusy under chatMu. Aborting a run does NOT touch the P3
	// trigger queue — the drain goroutine simply proceeds to the next queued fire.
	chatCancel map[string]context.CancelCauseFunc

	// triggerQ buffers P3 trigger fires PER AGENT. A per-agent "pump" launches runs up
	// to a concurrency limit derived from the agent's policy: serial → limit 1 (+ optional
	// merge); parallel → limit = trigger_max_parallel (0=∞), no merge. triggerActive
	// counts in-flight runs per agent (replaces a boolean drain flag); a run's
	// completion decrements it and re-pumps to fill the freed slot. triggerCfg caches
	// the agent's last-read policy so the pump never queries the DB while holding queueMu.
	// Distinct agents always run concurrently. Queue is in-memory (matches chatBusy); a
	// restart drops pending fires — the scheduler re-fires from watermarks next tick.
	queueMu       sync.Mutex
	triggerQ      map[string][]triggeredRun
	triggerActive map[string]int
	triggerCfg    map[string]triggerBehavior

	// profChatAgents caches a per-profile ChatAgent (chat page), keyed by profile id.
	// Built lazily on first use; invalidated when any profile is saved/activated/deleted
	// so edits take effect.
	profMu         sync.Mutex
	profChatAgents map[int64]*agent.ChatAgent // per-profile ChatAgent cache (chat page)

	// provByProfile caches ONE provider per LLM profile id so every agent bound or
	// pinned to the same profile shares a single provider instance — hence one rate
	// limiter. applyLLM also resolves the persisted global-active profile through this
	// cache, so global fallback and task chains do not accidentally double the
	// configured request rate. Cleared on profile edits, then repopulated by active reapply.
	provCacheMu   sync.Mutex
	provByProfile map[int64]*provEntry
	provCacheGen  uint64

	// llmHealth is the process-wide circuit-breaker state for LLM failover (round-robin).
	// It deliberately lives OUTSIDE the provider caches: rebuilding the chain
	// (saving an unrelated profile, flipping a setting) must not erase what we
	// learned about which backends are out of credit / rate-limited.
	llmHealth *llmpool.Registry

	// Explicit task chains use one task-scoped dynamic provider shared by goals,
	// planner, workers, and the main agent. Bundles are stable; their runtime reads
	// the persisted current profile at every new LLM call.
	taskAgentMu sync.Mutex
	taskAgents  map[string]*taskAgentBundle
	// taskAgentBuilds holds one mutex per task id so concurrent callers of
	// agentsForTask for the same task build it once, while different tasks build
	// in parallel (the cache mutex is not held during a build).
	taskAgentBuilds map[string]*sync.Mutex
	// taskAgentGen invalidates in-flight builds: a bundle started before the cache
	// was flushed is discarded, because it was built from replaced settings.
	taskAgentGen uint64
	archiveStore *archivestore.Store

	// Cold task archives run through one persistent FIFO worker. The buffered wake
	// channel coalesces enqueue bursts; the database remains the source of truth.
	archiveWake chan struct{}
	archiveWG   sync.WaitGroup
	side        *sideQuestionState

	// chatBridges runs the inbound chat bridges (P2-20, ported from ARTEX
	// issue #5): one long-poll loop per transport kind plus approval pushes.
	// Nil without a DB.
	chatBridges *chatBridgeRunner

	// programPoller keeps the bounty program inventory fresh. Nil without a DB.
	programPoller *ProgramPoller
	// programInsights runs LLM analysis for the hunt board. Built lazily by
	// registerProgramInsights; nil until routes are registered.
	programInsights *programInsightService
}

// provEntry is a cached provider + its config for one LLM profile id.
type provEntry struct {
	prov llm.Provider
	cfg  agent.Config
}

// triggeredRun is one queued P3 trigger fire awaiting its turn for an agent.
// taskID + mergeable let the drainer coalesce several event triggers (finding/goal)
// from the SAME task into one conversation before it starts (interval fires don't merge).
type triggeredRun struct {
	agentKey  string
	title     string
	message   string // event body (trigger text + tool/args/result etc.); no task description/goal header
	taskID    int64  // source task for finding/goal triggers; 0 for interval/none
	taskDesc  string // task description (task-level, same for the same task); rendered once when merging
	taskGoal  string // task goal (task-level, same for the same task); rendered once when merging
	mergeable bool   // true for finding/goal event triggers (merge by taskID)
}

// New builds the server. It returns an error instead of calling
// log.Fatalf for the one failure library construction cannot recover from
// on its own (an unloadable JWT signing key, XC-10): the caller decides
// whether that is fatal at its own boundary (cmd) or a test failure.
func New(ctx context.Context, m *Manager, skillDir string, dataDir string, keyDir string) (*Server, error) {
	key, err := loadOrCreateJWTKey(keyDir, dataDir, filepath.Dir(keyDir))
	if err != nil {
		return nil, fmt.Errorf("[auth] JWT key: %w", err)
	}
	// Make the data tree private to the server before any agent can run: the
	// per-task sandbox uids can only read their own task/session directory.
	agent.HardenDataDirLayout(dataDir)
	agent.HardenSkillsDir(skillDir)
	s := &Server{m: m, engine: NewEngine(m), ctx: ctx, skillDir: skillDir, jwtKey: key, jumpKey: jumpEncKey(key), chatBusy: map[string]bool{},
		chatCancel: map[string]context.CancelCauseFunc{}, triggerQ: map[string][]triggeredRun{},
		triggerActive: map[string]int{}, triggerCfg: map[string]triggerBehavior{},
		profChatAgents: map[int64]*agent.ChatAgent{},
		provByProfile:  map[int64]*provEntry{}, llmHealth: newLLMHealthRegistry(m.pg),
		taskAgents: map[string]*taskAgentBundle{}, archiveWake: make(chan struct{}, 1)}
	if m != nil {
		// Lease release is best-effort and async: a terminal task (including a
		// timeout settlement, which never goes through pause/delete) must not
		// leave paid cloud pads leased for the full TTL.
		m.onTaskTerminal = s.onTaskTerminal
	}
	if trusted, err := ParseTrustedProxies(os.Getenv("OBSIDRA_TRUSTED_PROXIES")); err != nil {
		// Fail closed: an unparsable list trusts nobody, so X-Forwarded-For
		// is ignored instead of being attributed per a guessed config.
		log.Printf("[auth] ignoring invalid OBSIDRA_TRUSTED_PROXIES: %v", err)
	} else {
		s.trustedProxies = trusted
	}
	if store, err := archivestore.FromEnv(); err != nil {
		log.Printf("[task-archive] S3 archive storage disabled: %v", err)
	} else {
		s.archiveStore = store
	}
	// A private-network lab target is legitimate when the task scope authorizes it;
	// the browser reach guard allows exactly that and keeps loopback/link-local/
	// metadata blocked (netguard's hard blocks stay unconditional).
	browserReachAllowance = func(ctx context.Context) (func(string) bool, []*net.IPNet) {
		if m == nil || m.Assets() == nil {
			return nil, nil
		}
		taskID := agent.RunInfoFrom(ctx).TaskID
		if taskID <= 0 {
			return nil, nil
		}
		scopes, err := m.Assets().ListTaskScope(taskID)
		if err != nil {
			return nil, nil
		}
		var domains []string
		var nets []*net.IPNet
		for _, sc := range scopes {
			switch sc.Kind {
			case "subdomain", "root_domain":
				if d := strings.ToLower(strings.TrimSpace(sc.Domain)); d != "" {
					domains = append(domains, d)
				}
			case "ip", "cidr":
				raw := strings.TrimSpace(sc.Net)
				if raw == "" {
					continue
				}
				if !strings.Contains(raw, "/") {
					raw += "/32"
				}
				if _, n, err := net.ParseCIDR(raw); err == nil {
					nets = append(nets, n)
				}
			}
		}
		hostAllowed := func(h string) bool {
			h = strings.ToLower(strings.TrimSuffix(h, "."))
			for _, d := range domains {
				if h == d || strings.HasSuffix(h, "."+d) {
					return true
				}
			}
			return false
		}
		return hostAllowed, nets
	}
	s.initSideQuestions()
	// An uninitialized instance reachable from the network must not let the first
	// caller claim the admin account: mint a token the operator reads from the log.
	s.initSetupToken()
	// Circuit-breaker threshold/cooldown are hot parameters on the failure path, so the global retry policy is pushed to the Registry once at startup,
	// and again on every policy save (saveLLMRetryPolicy).
	s.applyRetryPolicy()
	// Every task uses a stable task router. An empty explicit chain is resolved by
	// that router through Agent bindings and then the global provider, so adding a
	// first chain to a running task takes effect on its very next LLM call.
	s.engine.SetAuthoritativeAgentResolver(func(t *Task) (*agent.Planner, *agent.Worker) {
		if !s.taskRuntimeAvailable(t, "planner", "worker") {
			return nil, nil
		}
		b := s.agentsForTask(t)
		return b.pl, b.wk
	})
	// Global readiness (Ready()/llm_configured): a global active LLM provider is
	// installed. Task-level runnability is separate (ReadyFor → the resolver above).
	s.engine.SetReadiness(func() bool {
		s.cfgMu.Lock()
		defer s.cfgMu.Unlock()
		return s.llmOn
	})
	// Wire DB-stored prompt templates into the agents (new design §3.3 / §5a). With no
	// override row, agents keep their built-in defaults — behavior is unchanged.
	if m.pg != nil {
		agent.SetPromptOverride(func(key string) (string, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil {
				return "", false
			}
			t, err := m.pg.CurrentPrompt(a.ID)
			if err != nil || t == "" {
				return "", false
			}
			return t, true
		})
		// Wire DB-stored wrap-up (settlement) prompts. Empty column → built-in default.
		agent.WrapupOverride = func(key string) (string, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil || a.WrapupPrompt == "" {
				return "", false
			}
			return a.WrapupPrompt, true
		}
		// Wire DB-stored wrap-up turn budgets. 0 / missing → built-in per-agent default.
		agent.WrapupMaxTurnsOverride = func(key string) (int, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil || a.WrapupMaxTurns <= 0 {
				return 0, false
			}
			return a.WrapupMaxTurns, true
		}
		// Wire DB-stored TASK-TIMEOUT wrap-up prompt/turns (worker/planner). Empty/0 → default.
		agent.WrapupTaskTimeoutOverride = func(key string) (string, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil || a.TaskTimeoutWrapupPrompt == "" {
				return "", false
			}
			return a.TaskTimeoutWrapupPrompt, true
		}
		agent.WrapupTaskTimeoutTurnsOverride = func(key string) (int, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil || a.TaskTimeoutWrapupMaxTurns <= 0 {
				return 0, false
			}
			return a.TaskTimeoutWrapupMaxTurns, true
		}
		wireAssembledVision(s.analyzeImageForAgent)                  // wire analyze_image for custom/mobile conversation agents too
		wireAgentAugment(m.pg, s.skillDir, s.hostTools, m.TaskProxy) // wire visible skills/MCP + traffic/orchestration host tools into the agent toolset
		s.seedDefaultSkillVisibility()                               // one-time: every library skill becomes invocable by a hunting agent
		s.seedMobileSkillVisibility()                                // mobile/Android skill shipped after the library seed
		s.seedHexBrainSkillVisibility()                              // HexBrain research skill shipped after the library seed
		s.reconcileSkillVisibility()                                 // drop deleted skills; backfill newly added ones
		s.warnUnenabledSkills()                                      // a skill file nobody enabled is invisible, not just quiet
		wireToolsWithAccounts(m)                                     // domain catalog plus account-action authorization through the real approval workflow
		wireVisionApproval(m)                                        // every analyze_image call is approved before image bytes leave
		wireBrowserPolicy(m)                                         // browser scope gate surfaces + non-blocking approval + nested-MCP sensitive-call filter
		wireBrowserMCPLease(m, s)                                    // route Playwright MCP browser tools through the shared browser lease registry
		seedPrompts(m.pg)                                            // seed built-in agent default prompt bodies into agent_prompts (only when empty)
		s.seedOrchestrationTools()
		s.removeAttackChainGuideResidue()  // attack-chain guide removal: tool row + worker prompt paragraph
		s.restrictScopeExpansion()         // discovery must not widen a task's authorized scope
		s.upgradeTriagerEvidenceWorkflow() // reviewer can bind the proof traffic acceptance requires
		s.upgradeTriagerFeedbackCVSS()     // reviewer passes structured feedback (missing proof + suggested next test) and CVSS v3.1                                   // P2 cross-task orchestration tools seeded into the tools table (bindable per agent)
		if err := s.seedFindingRetester(); err != nil {
			log.Printf("[retester] seed: %v", err)
		}
		go s.evidenceStore().RunGC(s.ctx)
		go s.reconcileProviderCosts()          // one-shot: fill any missing OpenRouter charge from the provider's generation record
		go s.runHuntMemoryGC(s.ctx)            // hunt memory is a prior, not a record: pruned by age and volume
		go s.runLLMRecordsGC(s.ctx)            // llm_records holds full bodies; prune by age and row cap
		go s.runTrafficRetentionGC(s.ctx)      // opt-in traffic_retention_days: prune old capture exchanges in batches
		go s.runSessionRetentionGC(s.ctx)      // opt-in session_retention_days: prune old conv-* session workspaces
		go s.runTaskArtifactRetentionGC(s.ctx) // opt-in task_artifact_retention_days: prune terminal/missing task dirs
		go s.runDreamer(s.ctx)                 // P1-16 dreamer consolidation; OBSIDRA_DREAMER=off|shadow|on (off = no passes claimed)
		go s.runRSIScheduler(s.ctx)            // US7: idempotent scheduled capability snapshots (pause-aware)
		go s.runRSICriticSweeper(s.ctx)        // US6: automatic critic triggers (retest downgrade/post-accept evidence; pause-aware)
		go s.runRSIAlertDelivery(s.ctx)        // US7: deliver pending RSI alert events through rule channel_ids
		go s.runMemoryGC(s.ctx)                // stale hint TTL + working-control last-confirmed expiry
		go s.runLegislationGenerator(s.ctx)    // P6: draft KB proposals from hunt-memory clusters (pending review, never auto-applied)
		go s.captureHealthLoop()               // warn if capture is off while intents run (evidence unverifiable)
		go s.startTrafficDiscoveryLoop(s.ctx)  // promote captured parameterized traffic into endpoint assets
		go s.runEvPriorLearning(s.ctx)         // EV priors from observed outcomes, plus the class-compliance number
		s.seedPythonInterpreter()              // custom script tool: detect the python interpreter at startup and store it (only when empty)
		go newScheduler(s).Run(s.ctx)          // P3 trigger scheduler (time/finding/target events), custom agents only
		// Vulnerability IM push delivery engine. Runs alongside the Scheduler but independently: the push latency requirement (3s)
		// differs from the trigger cadence, and their failures stay independent — a stuck push must not affect agent triggering.
		go newNotifier(s).Run(s.ctx)
		// Inbound chat bridges (P2-20): long-poll loops re-read their config
		// row every round, so saving settings takes effect without a restart.
		// The approvals loop pushes pending intercept requests to chats that
		// selected the task, with Allow/Block buttons.
		s.chatBridges = newChatBridgeRunner(m.pg)
		s.chatBridges.handlers = s.chatBridgeHandlers
		go s.chatBridges.Run(s.ctx)
		go s.runChatBridgeApprovals(s.ctx)
		// Bounty program polling: refreshes programs, scope and public stats on each
		// platform's own schedule (15-30 minutes) and records what changed.
		s.programPoller = newProgramPoller(s.m.pg)
		s.programPoller.SetScopeUpdated(s.refreshCompanySnapshotsForProgram)
		go s.programPoller.Run(s.ctx)
		// Fill the tool cache for any enabled MCP that has none yet (notably the
		// seeded browser MCP on first run). Async so it never blocks startup.
		go s.discoverEmptyMCPsOnStartup()
		go s.syncDeviceAgentADBSocket(s.ctx) // learn the adb endpoint the device-agent owns
		go s.runMCPCacheRefreshLoop(s.ctx)   // TTL verification of MCP tool caches
		logSink.SetDB(ctx, m.pg)             // restore last 100 log rows and enable async persistence
	}
	// precedence: persisted DB config > env.
	if cfg, ok := s.loadLLMConfig(); ok {
		if err := s.applyLLM(cfg); err != nil {
			log.Printf("[engine] saved LLM config init failed — engine idle: %v", err)
		} else {
			log.Printf("[engine] LLM configured from DB: %s / %s", cfg.Provider(), cfg.Model)
			// Startup is one of the two moments the set of models in use changes.
			go s.refreshModelPrices(context.Background(), cfg.BaseURL, cfg.APIKey)
		}
	} else if cfg, ok := agent.FromEnv(); ok {
		if err := s.applyLLM(cfg); err != nil {
			log.Printf("[engine] env provider init failed — engine idle: %v", err)
		} else {
			log.Printf("[engine] LLM configured from env: %s / %s", cfg.Provider(), cfg.Model)
			go s.refreshModelPrices(context.Background(), cfg.BaseURL, cfg.APIKey)
		}
	} else {
		log.Printf("[engine] no LLM provider configured — engine idle until set via /api/llm or env")
	}
	go s.startPriceFeedRefresh(s.ctx)
	s.restoreTaskRuntimes()
	// Read s.ctx here, once, and hand the value to the goroutine: nothing may
	// read the field again after spawn, so a later reassignment (tests swap it
	// after cancel) cannot race this reader (go test -race proved the read at
	// recon_agent.go raced the fixture's s.ctx write).
	reconCtx := s.ctx
	go s.reconcileReconAfterStartup(reconCtx)
	go s.reconcileConcurrency()
	s.startTaskArchiveWorker()
	s.wireInterceptReviewer() // LLM fallback approval: commands that miss the intercept rules are judged by the model
	return s, nil
}

// Restored deadline and worker loops must inherit the same context as new tasks,
// including the side-question checkpoint publisher installed during startup.
func (s *Server) restoreTaskRuntimes() {
	m := s.m
	// reload tasks persisted on disk so the task list survives a restart, and
	// restore persisted paused state (so a task paused before restart stays paused).
	for _, t := range m.LoadExisting() {
		lifecycle := t.lifecycleSnapshot()
		// clear stale 'running' intents from a prior crash/restart (no live worker
		// owns them) so they re-claim instead of spinning forever in the UI.
		// SV-17: a failed reset must not be swallowed — the intents stay
		// 'running' under a dead owner, so fail this task paused (loops idle,
		// nothing re-claims the stale rows) and say so in the log.
		if n, err := t.Store.ResetRunningIntents(); err != nil {
			log.Printf("[engine] task %s reset stale running intents failed (%v); restoring it paused", t.ID, err)
			s.engine.Pause(t.ID, agent.AbortPausedOnReload)
		} else if n > 0 {
			log.Printf("[engine] task %s reset %d stale running intents to open", t.ID, n)
		}
		if lifecycle.Paused {
			s.engine.Pause(t.ID, agent.AbortPausedOnReload)
		}
		// Task-level timeout: start a deadline coordinator for every non-terminal task with a timeout, independent of the planner/worker
		// loop — inactive tasks can still be finalized after a restart when the deadline passes (an already-passed deadline finalizes right away).
		if !isTerminalStatus(lifecycle.Status) {
			s.engine.startDeadlineCoordinator(s.ctx, t)
			s.engine.startNoResultCoordinator(s.ctx, t)
		}
	}
	// The stored pause flag is the authority here: a manager-created handle can still carry
	// the pre-pause value, and goal seeding may call the LLM, which must never happen for a
	// task the operator paused. One query for the whole list instead of one per task.
	pausedAt, pausedErr := m.pg.PausedAtByExploration()
	if pausedErr != nil {
		// SV-17 fail-paused: the stored pause flag is the authority for the
		// restore loop below, and the in-memory handle can carry the
		// pre-pause value. If that read fails, restoring tasks as runnable
		// could resume engagements the operator paused or spend LLM calls
		// seeding goals for them. Treat every task as paused instead.
		log.Printf("[engine] paused-state read failed (%v); restoring all tasks fail-paused", pausedErr)
		pausedAt = nil
	}
	failPaused := pausedErr != nil
	// Restore every task that had already been admitted before shutdown. Starting
	// only the active UI task left other non-queued tasks counted as concurrency
	// occupants without live loops, which could permanently block the persistent
	// FIFO. Paused loops remain idle; queued tasks are admitted below as slots allow.
	for _, t := range m.List() {
		lifecycle := t.lifecycleSnapshot()
		if !lifecycle.Queued && !isTerminalStatus(lifecycle.Status) {
			paused := lifecycle.Paused || failPaused
			if _, ok := pausedAt[t.ExpID]; ok {
				paused = true
			}
			if failPaused {
				s.engine.Pause(t.ID, agent.AbortPausedOnReload)
			}
			// A task admitted just before a restart can be restored without goal nodes
			// (goal seeding happens at admission). Seed them for a task that may run;
			// paused tasks stay idle and get theirs on resume, which also seeds.
			//
			// Seeding can call the LLM, so it runs OFF the startup path, exactly like the
			// bootstrap path in startTaskEngine: New() must not wait on a model round-trip
			// for a task that was interrupted mid-admission. The task runs once its goals
			// exist, which keeps the round-0 invariant the bootstrap path has.
			if !paused && s.restoredTaskNeedsGoals(t) {
				go func(task *Task) {
					s.seedRestoredGoals(task)
					s.engine.Run(s.ctx, task)
				}(t)
				continue
			}
			s.engine.Run(s.ctx, t)
		}
	}
	// Recover one-shot mobile auto-dispatch for active tasks that were created
	// during a previous shutdown or before the LLM provider became ready.
	go s.retryPendingMobileAutoDispatch()
}

// agentMaxTurns returns the configured max_turns for an agent key (0 = unlimited,
// also the fallback when no DB or no row).
func (s *Server) agentMaxTurns(key string) int {
	if s.m.pg == nil {
		return 0
	}
	a, err := s.m.pg.GetAgentByKey(key)
	if err != nil || a == nil {
		return 0
	}
	return a.MaxTurns
}

// agentRunSeconds returns the configured wall-clock run budget (seconds) for an
// agent key (0 = unlimited; 1200 fallback when no DB or no row, matching schema).
func (s *Server) agentRunSeconds(key string) int {
	if s.m.pg == nil {
		return 1200
	}
	a, err := s.m.pg.GetAgentByKey(key)
	if err != nil || a == nil {
		return 1200
	}
	return a.RunSecs
}

// loadLLMConfig reads the active LLM profile from PG (llm_profiles).
func (s *Server) loadLLMConfig() (agent.Config, bool) {
	p, err := s.m.pg.ActiveProfile()
	if err != nil || p == nil {
		return agent.Config{}, false
	}
	cfg := agent.ConfigFrom(p.Format, p.Model, p.BaseURL, p.APIKey, p.Proxy)
	cfg.RatePerSecond, cfg.RatePerMinute = p.RatePerSecond, p.RatePerMinute
	cfg.ContextWindowK = p.ContextWindowK
	cfg.ThinkingType = p.ThinkingType
	cfg.ReasoningEffort = p.ReasoningEffort
	cfg.Stream = p.Streaming
	cfg.MaxTokens, cfg.MaxTokensField = p.MaxTokens, p.MaxTokensField
	cfg.CompactionThresholdTokens = p.CompactionThresholdTokens
	cfg.SessionHeaderKey = p.SessionHeaderKey
	cfg.Options = p.Options
	s.applyProfileRetry(&cfg, p)
	if s.profileProxyUsesTargetCapture(p) {
		log.Printf("[llm] profile %q refused: proxy %q is the target capture proxy; model-provider traffic must stay off the target recorder", p.Name, p.Proxy)
		return agent.Config{}, false
	}
	if cfg.APIKey == "" {
		return cfg, false
	}
	s.cfgMu.Lock()
	s.llmProf = p.Name
	s.cfgMu.Unlock()
	return cfg, true
}

// proxyEndpointParts parses a proxy endpoint into a normalized host and port.
// A missing scheme defaults to http and a missing port to the scheme default;
// leading-zero ports are canonicalized numerically.
func proxyEndpointParts(raw string) (host, port string, ok bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", false
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", "", false
	}
	host = strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return "", "", false
	}
	port = u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "https":
			port = "443"
		case "socks5", "socks5h":
			port = "1080"
		default:
			port = "80"
		}
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", "", false
	}
	return host, strconv.Itoa(n), true
}

func normalizeProxyIP(ip net.IP) string {
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.String()
}

// proxyHostCandidates expands host aliases that can reach the same listener:
// localhost/loopback forms, IPv4-mapped IPv6, and wildcard binds (which also
// accept every local interface address). When resolve is true, DNS names are
// resolved with a short timeout so a hostname aliasing a local listener cannot
// bypass the guard.
func proxyHostCandidates(host string, resolve bool) map[string]struct{} {
	out := map[string]struct{}{}
	add := func(h string) {
		if h != "" {
			out[h] = struct{}{}
		}
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return out
	}
	if ip := net.ParseIP(host); ip != nil {
		norm := normalizeProxyIP(ip)
		add(norm)
		if ip.IsUnspecified() {
			add("127.0.0.1")
			add("::1")
			if addrs, err := net.InterfaceAddrs(); err == nil {
				for _, a := range addrs {
					var ip net.IP
					switch v := a.(type) {
					case *net.IPNet:
						ip = v.IP
					case *net.IPAddr:
						ip = v.IP
					}
					if n := normalizeProxyIP(ip); n != "" {
						add(n)
					}
				}
			}
		}
		return out
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		add("127.0.0.1")
		add("::1")
	}
	add(host)
	if resolve {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		if ips, err := net.DefaultResolver.LookupIPAddr(ctx, host); err == nil {
			for _, ip := range ips {
				if n := normalizeProxyIP(ip.IP); n != "" {
					add(n)
				}
			}
		}
	}
	return out
}

func proxyHostSetsIntersect(a, b map[string]struct{}) bool {
	if len(a) > len(b) {
		a, b = b, a
	}
	for k := range a {
		if _, ok := b[k]; ok {
			return true
		}
	}
	return false
}

// sameProxyEndpoint compares two proxy URLs by canonical host:port, treating
// equivalent loopback/wildcard/IPv6-mapped forms and DNS aliases as the same
// endpoint.
func sameProxyEndpoint(a, b string) bool {
	ha, pa, oka := proxyEndpointParts(a)
	hb, pb, okb := proxyEndpointParts(b)
	if !oka || !okb || pa != pb {
		return false
	}
	if ha == hb {
		return true
	}
	if proxyHostSetsIntersect(proxyHostCandidates(ha, false), proxyHostCandidates(hb, false)) {
		return true
	}
	// Resolve only when at least one side is a hostname; IP literals are
	// already fully expanded above.
	if net.ParseIP(ha) == nil || net.ParseIP(hb) == nil {
		return proxyHostSetsIntersect(proxyHostCandidates(ha, true), proxyHostCandidates(hb, true))
	}
	return false
}

// profileProxyUsesTargetCapture reports whether an LLM profile's proxy is the
// task target recording proxy. Routing model traffic through the target
// recorder would leak provider traffic into captured evidence and bypass the
// "model provider stays off the target proxy" invariant.
func (s *Server) profileProxyUsesTargetCapture(p *db.LLMProfile) bool {
	if s == nil || s.m == nil || p == nil || strings.TrimSpace(p.Proxy) == "" {
		return false
	}
	for _, capture := range s.m.CaptureProxyAddrs() {
		if sameProxyEndpoint(p.Proxy, capture) {
			return true
		}
	}
	return false
}

// saveLLMConfig persists the LLM config as the active "default" profile in PG.
func (s *Server) saveLLMConfig(cfg agent.Config) error {
	if s.profileProxyUsesTargetCapture(&db.LLMProfile{Proxy: cfg.Proxy}) {
		return fmt.Errorf("LLM proxy %q is the target capture proxy; model-provider traffic must stay off the target recorder", cfg.Proxy)
	}
	// cfg.Provider() already returns one of the three valid format strings
	// (anthropic / openai / openai-responses), matching the DB CHECK constraint.
	format := cfg.Provider()
	var id int64
	// This legacy endpoint's request body carries no round-robin/transport/output-limit fields, so stored values are returned as-is —
	// otherwise every save silently resets the profile's priority, pool_exclude, streaming and output limits
	// (max_tokens / max_tokens_field) to zero.
	var priority int
	var poolExclude bool
	streaming := true // legacy and new profiles default to streaming
	var maxTokens int
	var maxTokensField string
	var compactionThreshold int
	var sessionHeaderKey string
	var affinityOptions llmpolicy.Options
	var retry db.RetryOverride
	if profs, _ := s.m.pg.ListProfiles(); profs != nil {
		for _, p := range profs {
			if p.Name == "default" {
				id, priority, poolExclude, streaming = p.ID, p.Priority, p.PoolExclude, p.Streaming
				maxTokens, maxTokensField = p.MaxTokens, p.MaxTokensField
				compactionThreshold = p.CompactionThresholdTokens
				sessionHeaderKey = p.SessionHeaderKey
				affinityOptions = p.Options
				retry = p.Retry
				break
			}
		}
	}
	newID, err := s.m.pg.SaveProfile(&db.LLMProfile{
		ID: id, Name: "default", Format: format, Model: cfg.Model, BaseURL: cfg.BaseURL, Proxy: cfg.Proxy,
		APIKey: cfg.APIKey, RatePerSecond: cfg.RatePerSecond, RatePerMinute: cfg.RatePerMinute,
		ContextWindowK: cfg.ContextWindowK, ThinkingType: cfg.ThinkingType, ReasoningEffort: cfg.ReasoningEffort, IsDefault: true,
		Priority: priority, PoolExclude: poolExclude, Streaming: streaming,
		MaxTokens: maxTokens, MaxTokensField: maxTokensField, CompactionThresholdTokens: compactionThreshold, SessionHeaderKey: sessionHeaderKey,
		Options: affinityOptions,
		Retry:   retry,
	})
	if err != nil {
		return err
	}
	return s.m.pg.SetActiveProfile(newID)
}

// reapplyActiveProfile hot-reloads the engine from the active DB profile so that
// saving or activating a profile takes effect without a restart. Best-effort:
// logs on failure and leaves the running engine untouched.
func (s *Server) reapplyActiveProfile() {
	cfg, ok := s.loadLLMConfig()
	if !ok {
		return
	}
	if err := s.applyLLM(cfg); err != nil {
		log.Printf("[engine] reapply active profile failed: %v", err)
		return
	}
	log.Printf("[engine] LLM reapplied from active profile: %s / %s", cfg.Provider(), cfg.Model)
	// Prices come from the provider's own catalogue, so a model this build has never
	// heard of still gets an exact estimate instead of "unknown".
	go s.refreshModelPrices(context.Background(), cfg.BaseURL, cfg.APIKey)
}

// webSearchFor gates the global web-search opts (backend/key) by an agent's own
// web_search flag: the backend/key come from the global config, each agent decides on/off.
func (s *Server) webSearchFor(key string) agent.WebSearchOpts {
	o := s.m.WebSearchOpts()
	if a, err := s.m.pg.GetAgentByKey(key); err != nil || a == nil || !a.WebSearch {
		o.Enabled = false
	}
	return o
}

// nonStreamingResolver returns a resolver capturing a profile's streaming choice.
// The agents read it per run; a profile change rebuilds the agents (applyLLM),
// so the captured value is always the one in effect for this build.
func nonStreamingResolver(cfg agent.Config) func() bool {
	nonStreaming := !cfg.Stream
	return func() bool { return nonStreaming }
}

// maxTokensResolver mirrors nonStreamingResolver for the per-reply output cap.
func maxTokensResolver(cfg agent.Config) func() int {
	maxTokens := cfg.MaxTokens
	return func() int { return maxTokens }
}

// applyLLM (re)builds the planner/worker/main-agent from cfg and installs them on
// the running engine as the GLOBAL active pair. Safe to call at runtime (UI configures LLM).
func (s *Server) applyLLM(cfg agent.Config) error {
	if s.profileProxyUsesTargetCapture(&db.LLMProfile{Proxy: cfg.Proxy}) {
		return fmt.Errorf("LLM proxy %q is the target capture proxy; model-provider traffic must stay off the target recorder", cfg.Proxy)
	}
	var prov llm.Provider
	// A persisted active profile must use the same cached provider as task chains
	// and Agent bindings, otherwise each path owns a separate rate limiter.
	if active, _ := s.m.pg.ActiveProfile(); active != nil {
		if activeCfg, ok := s.loadProfileConfig(active.ID); ok && activeCfg == cfg {
			prov, _, _ = s.providerForProfile(active.ID)
		}
	}
	if prov == nil {
		var err error
		prov, err = cfg.NewProvider()
		if err != nil {
			return err
		}
		// Non-persisted/env configs do not have a profile cache key.
		s.cfgMu.Lock()
		profName := s.llmProf
		s.cfgMu.Unlock()
		prov = llmrec.Wrap(prov, s.m.PG(), cfg.Model, profName, cfg.ThinkingType, cfg.ReasoningEffort, s.m.LLMRecordEnabled)
		prov = bindSideProvider(prov, cfg, 0, profName)
	}
	s.cfgMu.Lock()
	s.llmDirect = prov
	s.cfgMu.Unlock()
	// LLM round-robin (off by default): wrap the active profile in a failover chain that switches to the next one when the current profile is unavailable.
	// Only affects the path that uses the global active profile — agent-bound and task-pinned runs use providerForProfile
	// and still own that profile exclusively by default (see poolForBinding). Returns the original provider when disabled or no alternative exists, so behavior is unchanged.
	if act, err := s.m.pg.ActiveProfile(); err == nil && act != nil {
		prov = s.poolForActive(act.ID, prov, cfg)
	}
	// No global planner/worker pair: every task runs on its own task-routed pair
	// (agentsForTask), resolved through the engine's authoritative resolver. Global
	// readiness (Ready()/llm_configured) is reported from s.llmOn, set below.

	tx := transcript.NewStore(filepath.Join(s.m.dir, "transcripts"))
	// Same reason as the task path: a chat turn can reveal an account credential too.
	tx.SetRedactor(agent.NewAccountTranscriptRedactor().Redact)
	win := cfg.CompactionWindow()
	// chat stays the GLOBAL fallback since one ChatAgent serves many agent keys — its
	// per-agent binding is resolved at Chat time (runConversationSync →
	// chatAgentForProfile). The main-agent has no global instance: each task builds its
	// own via agentsForTask (task-routed), so nothing is constructed for it here.
	s.cfgMu.Lock()
	// chat agent serves MANY custom agents by key → it holds the GLOBAL opts
	// (backend/key) and gates Enabled per-conversation-agent at Chat time. Chat always uses the active profile.
	s.chatAgent = agent.NewChatAgent(prov, cfg.Model, s.m.dir, tx, win) // chat page runner
	s.chatAgent.SetProxy(s.m.ProxyAddr(), s.m.ProxyCACert())
	s.chatAgent.SetWebSearch(s.m.WebSearchOpts())
	s.chatAgent.SetGuard(s.chatGuard())
	s.chatAgent.SetNonStreaming(nonStreamingResolver(cfg))
	s.chatAgent.SetMaxTokens(maxTokensResolver(cfg))
	s.chatAgent.SetCompactionLimitsResolver(func() agent.CompactionLimits { return cfg.CompactionLimits() })
	s.chatAgent.SetNoaEnabled(s.m.NoaCompactionEnabled) // experimental: noa context compaction (read per run)
	s.llmProv = prov
	s.llmCfg = cfg
	s.llmOn = true
	s.cfgMu.Unlock()
	s.invalidateTaskAgents()
	// A task created while the LLM was not ready (or while the server was
	// restarting) may still need its one-shot mobile auto-dispatch.
	go s.retryPendingMobileAutoDispatch()

	// wake the active task so a task created while idle starts exploring.
	if t := s.m.ActiveTask(); t != nil {
		t.Notify()
	}
	return nil
}

// loadProfileConfig builds an agent.Config from a specific profile id (with its key).
// ok=false when the profile is missing or has no api key.
func (s *Server) loadProfileConfig(id int64) (agent.Config, bool) {
	p, err := s.m.pg.ProfileByID(id)
	if err != nil || p == nil {
		return agent.Config{}, false
	}
	cfg := agent.ConfigFrom(p.Format, p.Model, p.BaseURL, p.APIKey, p.Proxy)
	cfg.RatePerSecond, cfg.RatePerMinute = p.RatePerSecond, p.RatePerMinute
	cfg.ContextWindowK = p.ContextWindowK
	cfg.ThinkingType = p.ThinkingType
	cfg.ReasoningEffort = p.ReasoningEffort
	cfg.Stream = p.Streaming
	cfg.MaxTokens, cfg.MaxTokensField = p.MaxTokens, p.MaxTokensField
	cfg.CompactionThresholdTokens = p.CompactionThresholdTokens
	cfg.SessionHeaderKey = p.SessionHeaderKey
	cfg.Options = p.Options
	s.applyProfileRetry(&cfg, p)
	if s.profileProxyUsesTargetCapture(p) {
		log.Printf("[llm] profile %q refused: proxy %q is the target capture proxy; model-provider traffic must stay off the target recorder", p.Name, p.Proxy)
		return agent.Config{}, false
	}
	if cfg.APIKey == "" {
		return cfg, false
	}
	return cfg, true
}

// effectiveProfileForAgent resolves the LLM profile id an agent should run on, by
// precedence: agent binding (agents.llm_profile_id) → pin (task/conversation) → nil
// (caller falls back to the global active profile). A binding to a deleted profile
// can't happen (FK ON DELETE SET NULL); an otherwise-invalid one is dropped downstream
// by loadProfileConfig, letting the caller fall back.
func (s *Server) effectiveProfileForAgent(agentKey string, pinID *int64) *int64 {
	if s.m.pg != nil && agentKey != "" {
		if a, _ := s.m.pg.GetAgentByKey(agentKey); a != nil && a.LLMProfileID != nil {
			return a.LLMProfileID
		}
	}
	return pinID
}

// resolveChatAgent picks the ChatAgent for one conversation: the agent's own
// binding or this conversation's chosen profile first, the global active config
// only as a fallback. Both the send precheck and the background runner MUST use
// this — resolving differently in the two paths is how a conversation that had
// picked a valid profile still got rejected with "LLM not configured" when no global
// config was active.
func (s *Server) resolveChatAgent(c *db.Conversation) *agent.ChatAgent {
	ca := s.chatAgentRef()
	if eff := s.effectiveProfileForAgent(c.AgentKey, c.LLMProfileID); eff != nil {
		if pa := s.chatAgentForProfile(*eff); pa != nil {
			ca = pa
		}
	}
	return ca
}

// chatUnavailableReason explains why no ChatAgent could be resolved, so the user
// knows whether to add a config, activate one, or pick one for this conversation
// — rather than a flat "not configured" that hides which of those it is.
func (s *Server) chatUnavailableReason() string {
	if s.m.pg != nil {
		if profiles, err := s.m.pg.ListProfiles(); err == nil && len(profiles) == 0 {
			return "No LLM configured yet: go to System → LLM Config and add a profile"
		}
		if active, err := s.m.pg.ActiveProfile(); err == nil && active == nil {
			return "No active LLM profile: activate one under System → LLM Config, or pick a profile for this conversation"
		}
	}
	return "LLM not ready, cannot chat: check that System → LLM Config has a usable and active profile"
}

// providerForProfile returns a cached provider+cfg for a profile id, so every agent
// bound/pinned to the same profile shares one provider instance (one rate limiter).
// ok=false when the profile is missing/invalid → caller falls back to the global pair.
func (s *Server) providerForProfile(id int64) (llm.Provider, agent.Config, bool) {
	s.provCacheMu.Lock()
	if e := s.provByProfile[id]; e != nil {
		if s.profileProxyUsesTargetCapture(&db.LLMProfile{Proxy: e.cfg.Proxy}) {
			delete(s.provByProfile, id)
			s.provCacheGen++
		} else {
			s.provCacheMu.Unlock()
			return e.prov, e.cfg, true
		}
	}
	generation := s.provCacheGen
	s.provCacheMu.Unlock()
	cfg, ok := s.loadProfileConfig(id)
	if !ok {
		return nil, agent.Config{}, false
	}
	prov, err := cfg.NewProvider()
	if err != nil {
		log.Printf("[engine] build provider for LLM profile %d failed: %v", id, err)
		return nil, agent.Config{}, false
	}
	// Wrap with recorder, tagged with this profile's name.
	if p, _ := s.m.pg.ProfileByID(id); p != nil {
		prov = llmrec.Wrap(prov, s.m.PG(), cfg.Model, p.Name, cfg.ThinkingType, cfg.ReasoningEffort, s.m.LLMRecordEnabled)
		prov = bindSideProvider(prov, cfg, id, p.Name)
	}
	s.provCacheMu.Lock()
	if generation != s.provCacheGen {
		s.provCacheMu.Unlock()
		return s.providerForProfile(id)
	}
	if e := s.provByProfile[id]; e != nil { // lost the race → keep the winner
		prov, cfg = e.prov, e.cfg
	} else {
		s.provByProfile[id] = &provEntry{prov: prov, cfg: cfg}
		log.Printf("[engine] built provider for LLM profile %d (%s / %s)", id, cfg.Provider(), cfg.Model)
	}
	s.provCacheMu.Unlock()
	return prov, cfg, true
}

// chatAgentForProfile returns a ChatAgent built from a specific LLM profile, cached
// per profile id. Returns nil if the profile is missing or has no API key.
func (s *Server) chatAgentForProfile(id int64) *agent.ChatAgent {
	s.profMu.Lock()
	cached := s.profChatAgents[id]
	s.profMu.Unlock()
	if cached != nil {
		return cached
	}
	prov, cfg, ok := s.providerForProfile(id)
	if !ok {
		return nil
	}
	tx := transcript.NewStore(filepath.Join(s.m.dir, "transcripts"))
	// Same reason as the task path: a chat turn can reveal an account credential too.
	tx.SetRedactor(agent.NewAccountTranscriptRedactor().Redact)
	ca := agent.NewChatAgent(s.poolForBinding(id, prov, cfg), cfg.Model, s.m.dir, tx, cfg.CompactionWindow())
	ca.SetProxy(s.m.ProxyAddr(), s.m.ProxyCACert())
	ca.SetWebSearch(s.m.WebSearchOpts())
	ca.SetGuard(s.chatGuard())
	ca.SetNonStreaming(nonStreamingResolver(cfg))
	ca.SetMaxTokens(maxTokensResolver(cfg))
	ca.SetCompactionLimitsResolver(func() agent.CompactionLimits { return cfg.CompactionLimits() })
	ca.SetNoaEnabled(s.m.NoaCompactionEnabled) // experimental: noa context compaction (read per run)
	s.profMu.Lock()
	if ex := s.profChatAgents[id]; ex != nil { // lost the race → keep the winner
		ca = ex
	} else {
		s.profChatAgents[id] = ca
	}
	s.profMu.Unlock()
	return ca
}

// invalidateProfileAgents drops the per-profile ChatAgent + provider caches so a profile
// save/activate/delete — or an agent's binding change — rebuilds pinned tasks' agents
// (and re-resolves each agent's bound model) on their next round.
func (s *Server) invalidateProfileAgents() {
	s.profMu.Lock()
	s.profChatAgents = map[int64]*agent.ChatAgent{}
	s.profMu.Unlock()
	s.provCacheMu.Lock()
	s.provCacheGen++
	s.provByProfile = map[int64]*provEntry{}
	s.provCacheMu.Unlock()
	s.invalidateTaskAgents()
}

func (s *Server) chatAgentRef() *agent.ChatAgent {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	return s.chatAgent
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	s.registerBrowserTakeoverRoutes(mux)
	s.registerSideRoutes(mux)

	// Auth routes — exempt from JWT check (handled in requireAuth)
	mux.HandleFunc("GET /api/auth/status", s.authStatus)
	mux.HandleFunc("POST /api/auth/init", s.authInit)
	mux.HandleFunc("POST /api/auth/login", s.authLogin)
	mux.HandleFunc("POST /api/auth/logout", s.authLogout)
	mux.HandleFunc("POST /api/auth/change-password", s.authChangePassword)
	mux.HandleFunc("GET /api/auth/me", s.authMe)
	mux.HandleFunc("POST /api/auth/sse-ticket", s.authSseTicket)

	mux.HandleFunc("GET /api/health", s.health)
	mux.HandleFunc("GET /api/browser/status", s.browserAPIStatus)
	mux.HandleFunc("GET /api/browser/accounts", s.browserAPIListAccounts)
	mux.HandleFunc("POST /api/browser/accounts", s.browserAPICreateAccount)
	mux.HandleFunc("PUT /api/browser/accounts", s.browserAPIUpdateAccount)
	mux.HandleFunc("DELETE /api/browser/accounts", s.browserAPIDeleteAccount)
	mux.HandleFunc("GET /api/browser/profiles", s.browserAPIListProfiles)
	mux.HandleFunc("POST /api/browser/profiles", s.browserAPICreateProfile)
	mux.HandleFunc("PUT /api/browser/profiles", s.browserAPIUpdateProfile)
	mux.HandleFunc("DELETE /api/browser/profiles", s.browserAPIDeleteProfile)
	mux.HandleFunc("POST /api/browser/connection", s.browserAPIConnection)
	mux.HandleFunc("GET /api/browser/sessions", s.browserAPIListSessions)
	mux.HandleFunc("GET /api/stats", s.stats)
	mux.HandleFunc("GET /api/system/metrics", s.systemMetrics)
	mux.HandleFunc("GET /api/logs", s.getLogs)
	mux.HandleFunc("GET /api/logs/history", s.getLogsHistory)
	mux.HandleFunc("GET /api/logs/stream", s.streamLogs)

	// One-click page update. Uses the default JWT auth (auth.go only exempts /api/auth/* and
	// /api/health), so these endpoints that modify the program itself naturally require a login.

	mux.HandleFunc("GET /api/tasks", s.listTasks)
	mux.HandleFunc("POST /api/tasks/goals/preview", s.previewTaskGoals)
	mux.HandleFunc("POST /api/tasks/goals/rewrite", s.rewriteTaskGoal)
	mux.HandleFunc("POST /api/tasks", s.createTask)
	mux.HandleFunc("GET /api/task-categories", s.pgListTaskCategories)
	mux.HandleFunc("POST /api/task-categories", s.pgCreateTaskCategory)
	mux.HandleFunc("PATCH /api/task-categories/{id}", s.pgRenameTaskCategory)
	mux.HandleFunc("DELETE /api/task-categories/{id}", s.pgDeleteTaskCategory)
	mux.HandleFunc("POST /api/tasks/category/batch", s.updateTasksCategoryBatch)
	mux.HandleFunc("GET /api/task-templates", s.pgListTaskTemplates)
	mux.HandleFunc("POST /api/task-templates", s.pgCreateTaskTemplate)
	mux.HandleFunc("PATCH /api/task-templates/{id}", s.pgUpdateTaskTemplate)
	mux.HandleFunc("DELETE /api/task-templates/{id}", s.pgDeleteTaskTemplate)
	mux.HandleFunc("GET /api/tasks/{id}", s.getTask)
	mux.HandleFunc("PATCH /api/tasks/{id}", s.updateTaskMetadata)
	mux.HandleFunc("POST /api/tasks/{id}/timeout", s.taskUpdateTimeout)
	mux.HandleFunc("PATCH /api/tasks/{id}/category", s.updateTaskCategory)
	// task-level asset block/allow rules
	mux.HandleFunc("GET /api/tasks/{id}/intercept-rules", s.taskInterceptListRules)
	mux.HandleFunc("POST /api/tasks/{id}/intercept-rules", s.taskInterceptCreateRule)
	mux.HandleFunc("PUT /api/tasks/{id}/intercept-rules/{rid}", s.taskInterceptUpdateRule)
	mux.HandleFunc("DELETE /api/tasks/{id}/intercept-rules/{rid}", s.taskInterceptDeleteRule)
	mux.HandleFunc("POST /api/tasks/{id}/intercept-rules/{rid}/toggle", s.taskInterceptToggleRule)
	mux.HandleFunc("POST /api/tasks/control/batch", s.controlTasksBatch)
	mux.HandleFunc("GET /api/task-archives", s.listTaskArchives)
	mux.HandleFunc("GET /api/task-archives/{id}", s.getTaskArchive)
	mux.HandleFunc("POST /api/tasks/{id}/archive", s.queueTaskArchive)
	mux.HandleFunc("POST /api/tasks/archive/batch", s.queueTaskArchivesBatch)
	mux.HandleFunc("POST /api/task-archives/{id}/restore", s.queueTaskArchiveRestore)
	mux.HandleFunc("POST /api/task-archives/restore/batch", s.restoreTaskArchivesBatch)
	mux.HandleFunc("DELETE /api/task-archives/{id}", s.queueTaskArchiveDelete)
	mux.HandleFunc("POST /api/task-archives/delete/batch", s.deleteTaskArchivesBatch)
	mux.HandleFunc("GET /api/tasks/{id}/coverage", s.taskCoverage)
	mux.HandleFunc("GET /api/tasks/{id}/evidence-health", s.taskEvidenceHealth)
	// Single task reviewer: /review is the canonical force-run; /missed-review
	// remains as an alias for existing scripts and callers.
	mux.HandleFunc("POST /api/tasks/{id}/review", s.reviewerForce)
	mux.HandleFunc("POST /api/tasks/{id}/missed-review", s.reviewerForce)
	mux.HandleFunc("GET /api/tasks/{id}/canonical-surface", s.taskCanonicalSurface)
	mux.HandleFunc("GET /api/tasks/{id}/coverage-graph", s.taskCoverageGraph)
	mux.HandleFunc("GET /api/tasks/{id}/asset-refs", s.taskAssetRefs)
	mux.HandleFunc("POST /api/tasks/{id}/assets", s.attachTaskAssets)
	mux.HandleFunc("DELETE /api/tasks/{id}/assets/{assetID}", s.detachTaskAsset)
	mux.HandleFunc("GET /api/tasks/{id}/intent-assets", s.taskIntentAssets)

	// workspace file manager (over workDir)
	mux.HandleFunc("GET /api/workspace/list", s.wsList)
	mux.HandleFunc("GET /api/workspace/read", s.wsRead)
	mux.HandleFunc("POST /api/workspace/write", s.wsWrite)
	mux.HandleFunc("POST /api/workspace/mkdir", s.wsMkdir)
	mux.HandleFunc("DELETE /api/workspace/delete", s.wsDelete)
	mux.HandleFunc("GET /api/workspace/download", s.wsDownload)
	mux.HandleFunc("POST /api/workspace/upload", s.wsUpload)
	mux.HandleFunc("GET /api/tasks/{id}/scope", s.taskScopeList)
	mux.HandleFunc("POST /api/tasks/{id}/scope", s.taskScopeAdd)
	mux.HandleFunc("DELETE /api/tasks/{id}/scope/{sid}", s.taskScopeDelete)
	mux.HandleFunc("GET /api/tasks/{id}/scope/audit", s.taskScopeAudit)
	mux.HandleFunc("GET /api/tasks/{id}/goals", s.listGoals)                       // goals: list all goals of this task
	mux.HandleFunc("POST /api/tasks/{id}/goals", s.addGoal)                        // goals: manually add a goal (revives the task)
	mux.HandleFunc("POST /api/tasks/{id}/goals/regenerate", s.regenerateTaskGoal)  // goals: re-derive the task goal from its description
	mux.HandleFunc("PATCH /api/tasks/{id}/goals/{gid}", s.editGoal)                // goals: edit a goal (revives the task)
	mux.HandleFunc("DELETE /api/tasks/{id}/goals/{gid}", s.deleteGoal)             // goals: hard-delete a goal (no revive)
	mux.HandleFunc("GET /api/tasks/{id}/goals/{gid}/proofs", s.taskGoalProofs)     // goal proofs + digest verification
	mux.HandleFunc("GET /api/tasks/{id}/constraints", s.listConstraints)           // constraints: list this task's operating constraints
	mux.HandleFunc("POST /api/tasks/{id}/constraints", s.addConstraint)            // constraints: add a constraint (planner not notified)
	mux.HandleFunc("PATCH /api/tasks/{id}/constraints/{cid}", s.editConstraint)    // constraints: edit a constraint
	mux.HandleFunc("DELETE /api/tasks/{id}/constraints/{cid}", s.deleteConstraint) // constraints: delete a constraint
	mux.HandleFunc("POST /api/tasks/{id}/control", s.control)
	mux.HandleFunc("PUT /api/tasks/{id}/llm", s.updateTaskLLMProfiles)
	mux.HandleFunc("GET /api/tasks/{id}/llm/resolution", s.taskLLMResolutionHandler)
	mux.HandleFunc("POST /api/tasks/{id}/intents/{iid}/control", s.controlIntent)
	mux.HandleFunc("POST /api/tasks/{id}/intents/{iid}/messages", s.sendWorkerMessage)
	mux.HandleFunc("POST /api/tasks/{id}/intents/{iid}/rerun", s.rerunIntent)    // re-run a single blocked/exhausted/stopped intent
	mux.HandleFunc("POST /api/tasks/{id}/intents/rerun-blocked", s.rerunBlocked) // batch re-run every blocked intent in this task
	mux.HandleFunc("POST /api/active", s.setActive)

	mux.HandleFunc("GET /api/llm", s.getLLM)
	mux.HandleFunc("POST /api/llm", s.setLLM)
	mux.HandleFunc("POST /api/llm/test", s.testLLM)

	// asset system
	mux.HandleFunc("GET /api/assets", s.listAssets)
	mux.HandleFunc("GET /api/assets/counts", s.assetCounts)
	mux.HandleFunc("POST /api/assets", s.insertAssets)
	mux.HandleFunc("DELETE /api/assets", s.deleteAssets)

	// company system
	mux.HandleFunc("GET /api/companies", s.listCompanies)
	mux.HandleFunc("POST /api/companies", s.createCompany)
	mux.HandleFunc("GET /api/companies/{id}", s.getCompany)
	mux.HandleFunc("GET /api/companies/{id}/programs", s.listCompanyPrograms)
	mux.HandleFunc("GET /api/companies/{id}/programs/{programId}", s.getCompanyProgramDetail)
	mux.HandleFunc("DELETE /api/companies/{id}", s.deleteCompany)
	mux.HandleFunc("POST /api/companies/{id}/scope", s.addCompanyScope)
	mux.HandleFunc("POST /api/companies/reattribute", s.reattribute)

	// bounty program system (see server/programs.go)
	s.registerPrograms(mux)
	s.registerOOB(mux)
	s.registerHuntMemory(mux)
	s.registerLLMRecords(mux)
	s.registerSMS(mux)
	s.registerEvPriors(mux)
	s.registerNoise(mux)

	mux.HandleFunc("GET /api/exploration/frontier", s.frontier)
	mux.HandleFunc("GET /api/exploration/findings", s.findings)
	mux.HandleFunc("GET /api/exploration/findings/groups", s.findingGroups)
	mux.HandleFunc("GET /api/exploration/findings/asset-tree", s.findingAssetTree)
	mux.HandleFunc("GET /api/exploration/findings/stats", s.findingStats)
	mux.HandleFunc("GET /api/exploration/findings/export", s.findingsExport)
	s.registerFindingTraffic(mux)
	mux.HandleFunc("GET /api/exploration/findings/{id}", s.getFinding)
	mux.HandleFunc("GET /api/exploration/findings/{id}/events", s.getFindingEvents)
	mux.HandleFunc("GET /api/exploration/findings/{id}/lineage", s.findingLineage)
	mux.HandleFunc("POST /api/exploration/findings/{id}/deepen", s.deepenFinding)
	mux.HandleFunc("GET /api/exploration/findings/{id}/retests", s.listFindingRetests)
	mux.HandleFunc("POST /api/exploration/findings/{id}/cold-review", s.runFindingColdReviewHandler)
	mux.HandleFunc("GET /api/exploration/findings/{id}/cold-reviews", s.listFindingColdReviewsHandler)
	mux.HandleFunc("GET /api/exploration/findings/{id}/receipts", s.findingReceiptsHandler)
	mux.HandleFunc("POST /api/exploration/findings/{id}/second-account-replay", s.runSecondAccountReplayHandler)
	mux.HandleFunc("GET /api/exploration/findings/retests/active", s.listActiveFindingRetests)
	mux.HandleFunc("POST /api/exploration/findings/{id}/retests", s.startFindingRetest)
	mux.HandleFunc("PATCH /api/exploration/findings/{id}", s.patchFinding)
	mux.HandleFunc("DELETE /api/exploration/findings/{id}", s.deleteFinding)
	mux.HandleFunc("GET /api/exploration/intents", s.intents)
	mux.HandleFunc("GET /api/exploration/graph", s.explorationGraph)
	mux.HandleFunc("GET /api/exploration/nodes", s.explorationNodes)
	mux.HandleFunc("GET /api/exploration/activity", s.activity)
	mux.HandleFunc("GET /api/exploration/activity/history", s.activityHistory)
	mux.HandleFunc("GET /api/exploration/main-sessions", s.mainSessions)
	mux.HandleFunc("POST /api/exploration/main-session/new", s.newMainSession)
	mux.HandleFunc("GET /api/exploration/activity/stream", s.streamActivity)
	mux.HandleFunc("GET /api/exploration/activity/{seq}", s.activityDetail)
	mux.HandleFunc("GET /api/exploration/tokens", s.tokenStats)
	mux.HandleFunc("GET /api/tokens/daily", s.tokenDailyStats)
	mux.HandleFunc("GET /api/tokens/conversations", s.conversationTokens)
	mux.HandleFunc("GET /api/tokens/usage", s.pgUsageStats) // global llm_usage aggregate (new dashboard view)

	mux.HandleFunc("GET /api/audit", s.getAudit)
	mux.HandleFunc("GET /api/diagnostics", s.diagnostics)
	mux.HandleFunc("GET /api/audit/verify", s.auditChainVerify)
	mux.HandleFunc("POST /api/gc", s.gc)
	mux.HandleFunc("GET /api/traffic", s.getTraffic)
	mux.HandleFunc("GET /api/traffic/hosts", s.getTrafficHosts)
	mux.HandleFunc("DELETE /api/traffic", s.deleteTraffic)
	mux.HandleFunc("DELETE /api/traffic/hosts", s.deleteTrafficHosts)
	mux.HandleFunc("DELETE /api/traffic/all", s.deleteAllTraffic)
	mux.HandleFunc("GET /api/traffic/exchange", s.getTrafficExchange)
	mux.HandleFunc("GET /api/traffic/exchange/screenshot", s.getTrafficExchangeScreenshot)
	mux.HandleFunc("POST /api/traffic/exchange/screenshot", s.getTrafficExchangeScreenshot)
	mux.HandleFunc("GET /api/traffic/har", s.getTrafficHAR)
	mux.HandleFunc("POST /api/traffic/replay/{id}", s.replayTraffic)
	// Traffic a hunter captured in their own browser (DevTools panel) can be imported as
	// evidence. It is never dialled, validated hard, marked as imported, and can seed an
	// exploration hint so the next round starts from it instead of rediscovering the endpoint.
	mux.HandleFunc("POST /api/traffic/import", s.browserImportExchange)

	// Vision lane: a separate profile reads screenshots and returns a text summary, so an
	// image never enters the main model history and the vision spend is metered apart.
	mux.HandleFunc("GET /api/vision", s.getVision)
	mux.HandleFunc("PUT /api/vision", s.putVision)
	mux.HandleFunc("GET /api/traffic/blob", s.getTrafficBlob)
	mux.HandleFunc("GET /api/commands", s.pgListCommands)
	mux.HandleFunc("GET /api/commands/stats", s.pgToolStats) // call counts aggregated by tool
	mux.HandleFunc("GET /api/llm/records", s.pgListLLMRecords)
	mux.HandleFunc("DELETE /api/llm/records", s.pgDeleteLLMRecords)
	mux.HandleFunc("GET /api/llm/records/tasks", s.pgLLMTasks)
	mux.HandleFunc("GET /api/llm/records/by-model", s.pgTokenByModel) // this task's token usage aggregated by model
	mux.HandleFunc("GET /api/llm/records/{id}", s.pgGetLLMRecord)
	mux.HandleFunc("GET /api/settings", s.getSettings)
	// Test-account vault and its verification-mail settings. The literal mail-settings
	// patterns are registered before the {id} ones; Go's mux would prefer them anyway.
	mux.HandleFunc("GET /api/accounts", s.vaultListAccounts)
	mux.HandleFunc("POST /api/accounts", s.vaultAddAccount)
	mux.HandleFunc("GET /api/accounts/mail-settings", s.getAccountMailSettings)
	mux.HandleFunc("PUT /api/accounts/mail-settings", s.putAccountMailSettings)
	mux.HandleFunc("POST /api/accounts/mail-settings/test", s.testAccountMailSettings)
	mux.HandleFunc("POST /api/accounts/{id}/reveal", s.vaultRevealAccount)
	mux.HandleFunc("DELETE /api/accounts/{id}", s.vaultDeleteAccount)
	mux.HandleFunc("PUT /api/settings", s.putSettings)
	// Vulnerability IM push. A channel is a "multiple instances, each with its own filters" resource, so it gets its own group of
	// REST endpoints instead of being stuffed into the flat /api/settings key-value store.
	mux.HandleFunc("GET /api/notify/meta", s.notifyMeta)
	mux.HandleFunc("GET /api/notify/channels", s.notifyListChannels)
	mux.HandleFunc("POST /api/notify/channels", s.notifyCreateChannel)
	mux.HandleFunc("PATCH /api/notify/channels/{id}", s.notifyUpdateChannel)
	mux.HandleFunc("DELETE /api/notify/channels/{id}", s.notifyDeleteChannel)
	mux.HandleFunc("POST /api/notify/channels/{id}/test", s.notifyTestChannel)
	mux.HandleFunc("GET /api/notify/deliveries", s.notifyListDeliveries)
	mux.HandleFunc("POST /api/notify/deliveries/{id}/retry", s.notifyRetryDelivery)
	mux.HandleFunc("POST /api/settings/web-search/test", s.testWebSearch)
	s.registerMobileCloudRoutes(mux)
	s.registerH1GatewayRoutes(mux)
	s.registerMailboxRoutes(mux)
	mux.HandleFunc("GET /api/report", s.getReport)
	mux.HandleFunc("GET /api/tasks/{id}/review", s.taskReview)
	mux.HandleFunc("GET /api/tasks/{id}/factory-metrics", s.taskFactoryMetrics)
	mux.HandleFunc("POST /api/traffic/compact", s.compactTrafficIndex)
	mux.HandleFunc("POST /api/findings/cleanup-orphans", s.cleanupOrphanPendingFindings)
	mux.HandleFunc("GET /api/findings/{id}/readiness", s.findingReadiness)
	mux.HandleFunc("GET /api/tasks/{id}/finding-cases", s.taskFindingCases)
	mux.HandleFunc("GET /api/tasks/{id}/auth-matrix", s.taskAuthMatrix)
	mux.HandleFunc("GET /api/tasks/{id}/intel", s.taskIntel)
	mux.HandleFunc("GET /api/tasks/{id}/files", s.taskFiles)
	mux.HandleFunc("GET /api/tasks/{id}/files/download", s.taskFileDownload)
	mux.HandleFunc("GET /api/report/validate", s.validateReport)
	mux.HandleFunc("GET /api/chat/mentions", s.searchChatMentions)
	mux.HandleFunc("POST /api/chat", s.chat)
	mux.HandleFunc("POST /api/chat/upload", s.chatUpload) // mode 1 file upload: lands in the conversation/task workdir uploads/
	mux.HandleFunc("GET /api/tasks/{id}/chat/status", s.taskChatStatus)
	mux.HandleFunc("POST /api/tasks/{id}/chat/stop", s.stopChat)

	// --- Admin API (PostgreSQL data source; new database and admin design) ---
	mux.HandleFunc("DELETE /api/tasks/{id}", s.pgDeleteTask)
	// Agents
	// conversations (chat page)
	mux.HandleFunc("GET /api/conversations", s.pgListConversations)
	mux.HandleFunc("POST /api/conversations", s.pgCreateConversation)
	mux.HandleFunc("POST /api/conversations/delete/batch", s.pgDeleteConversationsBatch)
	mux.HandleFunc("PATCH /api/conversations/{id}", s.pgRenameConversation)
	mux.HandleFunc("PATCH /api/conversations/{id}/profile", s.pgUpdateConversation)
	mux.HandleFunc("DELETE /api/conversations/{id}", s.pgDeleteConversation)
	mux.HandleFunc("GET /api/conversations/{id}/messages", s.pgConversationMessages)
	mux.HandleFunc("POST /api/conversations/{id}/messages", s.pgSendConversationMessage)
	mux.HandleFunc("POST /api/conversations/{id}/stop", s.pgStopConversation)
	mux.HandleFunc("GET /api/conversations/{id}/messages/{seq}", s.pgConversationMsgDetail)

	mux.HandleFunc("GET /api/agents", s.pgListAgents)
	mux.HandleFunc("POST /api/agents", s.pgCreateAgent)
	mux.HandleFunc("GET /api/agents/{key}", s.pgGetAgent)
	mux.HandleFunc("PATCH /api/agents/{key}", s.pgUpdateAgent)
	mux.HandleFunc("DELETE /api/agents/{key}", s.pgDeleteAgent)
	mux.HandleFunc("PUT /api/agents/{key}/config", s.pgSaveAgentConfig)
	mux.HandleFunc("PUT /api/agents/{key}/prompt", s.pgSavePrompt)
	mux.HandleFunc("POST /api/agents/{key}/prompt/reset", s.pgResetPrompt)
	mux.HandleFunc("PUT /api/agents/{key}/wrapup", s.pgSaveWrapup)
	mux.HandleFunc("POST /api/agents/{key}/wrapup/reset", s.pgResetWrapup)
	mux.HandleFunc("PUT /api/agents/{key}/wrapup/task-timeout", s.pgSaveTaskTimeoutWrapup)
	mux.HandleFunc("POST /api/agents/{key}/wrapup/task-timeout/reset", s.pgResetTaskTimeoutWrapup)
	mux.HandleFunc("GET /api/agents/{key}/triggers", s.pgListTriggers)
	mux.HandleFunc("POST /api/agents/{key}/triggers", s.pgCreateTrigger)
	mux.HandleFunc("PATCH /api/triggers/{id}", s.pgUpdateTrigger)
	mux.HandleFunc("DELETE /api/triggers/{id}", s.pgDeleteTrigger)
	mux.HandleFunc("GET /api/agents/{key}/prompts", s.pgListPromptVersions)
	mux.HandleFunc("GET /api/agents/{key}/variables", s.pgPromptVars)
	mux.HandleFunc("POST /api/agents/{key}/prompt/preview", s.pgPreviewPrompt)
	mux.HandleFunc("GET /api/agents/{key}/visibility", s.pgGetAgentVisibility)
	mux.HandleFunc("PUT /api/agents/{key}/visibility", s.pgSetAgentVisibility)
	// built-in tool catalog (description/param defaults are editable and bound per agent; key and handler live in code)
	mux.HandleFunc("GET /api/tools", s.pgListTools)
	mux.HandleFunc("PUT /api/tools/{key}", s.pgUpdateTool)
	mux.HandleFunc("POST /api/tools/custom", s.pgCreateCustomTool)
	mux.HandleFunc("POST /api/tools/custom/test", s.pgTestCustomTool)
	mux.HandleFunc("PUT /api/tools/custom/{key}", s.pgUpdateCustomTool)
	mux.HandleFunc("DELETE /api/tools/custom/{key}", s.pgDeleteCustomTool)
	mux.HandleFunc("POST /api/settings/python/detect", s.pgDetectPython)
	mux.HandleFunc("POST /api/tools/{key}/reset", s.pgResetTool)
	// MCP CRUD
	mux.HandleFunc("GET /api/mcp", s.pgListMCP)
	mux.HandleFunc("POST /api/mcp", s.pgSaveMCP)
	mux.HandleFunc("DELETE /api/mcp/{id}", s.pgDeleteMCP)
	mux.HandleFunc("GET /api/mcp/{id}/tools", s.pgMCPTools)
	mux.HandleFunc("POST /api/mcp/{id}/refresh", s.pgRefreshMCP)
	mux.HandleFunc("POST /api/mcp/refresh-all", s.pgRefreshAllMCP)

	// Token API for the inbound MCP endpoint (POST /mcp, mounted on the root mux
	// below because it is not an /api/ path). Token management itself stays behind
	// the admin login like every other management route.
	mux.HandleFunc("POST /api/mcp-server/tokens", s.mcpCreateToken)
	mux.HandleFunc("GET /api/mcp-server/tokens", s.mcpListTokens)
	mux.HandleFunc("DELETE /api/mcp-server/tokens/{id}", s.mcpRevokeToken)
	// asset sync — mosaic data source
	mux.HandleFunc("GET /api/sync/mosaic/status", s.syncMSStatus)
	mux.HandleFunc("POST /api/sync/mosaic/datasource", s.syncMSDatasource)
	mux.HandleFunc("GET /api/sync/mosaic/targets", s.syncMSTargets)
	mux.HandleFunc("POST /api/sync/mosaic/sync", s.syncMSRun)
	mux.HandleFunc("GET /api/sync/mosaic/hosts", s.syncMSHosts)
	mux.HandleFunc("GET /api/sync/mosaic/hosts/{host}", s.syncMSHostDetail)
	mux.HandleFunc("GET /api/sync/mosaic/health", s.syncMSHealth)
	mux.HandleFunc("POST /api/sync/mosaic/scan", s.syncMSStartScan)
	mux.HandleFunc("GET /api/sync/mosaic/scan/{job_id}", s.syncMSScanStatus)
	mux.HandleFunc("POST /api/sync/mosaic/scan/{job_id}/cancel", s.syncMSCancelScan)
	mux.HandleFunc("GET /api/sync/mosaic/service", s.syncMSServiceStatus)
	mux.HandleFunc("POST /api/sync/mosaic/service", s.syncMSServiceControl)
	mux.HandleFunc("POST /api/sync/mosaic/targets", s.syncMSAddTarget)
	mux.HandleFunc("DELETE /api/sync/mosaic/targets/{root}", s.syncMSDeleteTarget)
	mux.HandleFunc("GET /api/sync/mosaic/diff", s.syncMSDiff)
	mux.HandleFunc("POST /api/sync/mosaic/diff/ingest", s.syncMSDiffIngest)
	mux.HandleFunc("GET /api/sync/mosaic/findings", s.syncMSFindings)
	mux.HandleFunc("GET /api/sync/mosaic/shot/{host}", s.syncMSHostScreenshot)
	mux.HandleFunc("POST /api/sync/mosaic/shot/{host}/take", s.syncMSTakeScreenshot)
	// Skill CRUD (filesystem)
	mux.HandleFunc("GET /api/skills", s.fsListSkills)
	mux.HandleFunc("POST /api/skills", s.fsCreateSkill)
	mux.HandleFunc("POST /api/skills/upload", s.fsUploadSkill)
	mux.HandleFunc("DELETE /api/skills/{name}", s.fsDeleteSkill)
	mux.HandleFunc("GET /api/skills/missing", s.fsMissingSkills)
	mux.HandleFunc("GET /api/skill-gaps", s.skillGaps)
	mux.HandleFunc("GET /api/tasks/{id}/outcome", s.taskOutcome)
	mux.HandleFunc("GET /api/tasks/{id}/escalations", s.listTaskEscalations)
	mux.HandleFunc("GET /api/tasks/{id}/lessons", s.taskLessons)
	mux.HandleFunc("POST /api/tasks/{id}/lessons/extract", s.extractTaskLessons) // skill names that missed (called but nonexistent)
	// RSI evolution plane (shadow-only): capability snapshots + strategy-candidate
	// lifecycle records. Nothing here changes prompts, skills, tools, guard or scope.
	mux.HandleFunc("GET /api/rsi/capability", s.rsiCapabilityList)
	mux.HandleFunc("POST /api/rsi/capability/snapshot", s.rsiCapabilitySnapshot)
	mux.HandleFunc("GET /api/rsi/candidates", s.rsiCandidateList)
	mux.HandleFunc("POST /api/rsi/candidates", s.rsiCandidateCreate)
	mux.HandleFunc("POST /api/rsi/candidates/{id}/benchmark", s.rsiCandidateBenchmark)
	mux.HandleFunc("POST /api/rsi/candidates/{id}/transition", s.rsiCandidateTransition)
	mux.HandleFunc("POST /api/rsi/benchmarks", s.rsiBenchmarkCreate)
	mux.HandleFunc("GET /api/rsi/benchmarks", s.rsiBenchmarkList)
	mux.HandleFunc("GET /api/rsi/benchmarks/{run_key}", s.rsiBenchmarkGet)
	mux.HandleFunc("POST /api/rsi/benchmarks/{run_key}/withdraw", s.rsiBenchmarkWithdraw)
	mux.HandleFunc("GET /api/rsi/candidates/{id}/evidence", s.rsiCandidateEvidence)
	mux.HandleFunc("POST /api/rsi/candidates/{id}/evaluations", s.rsiEvaluationCreate)
	mux.HandleFunc("GET /api/rsi/evaluations", s.rsiEvaluationList)
	mux.HandleFunc("GET /api/rsi/evaluations/{id}", s.rsiEvaluationGet)
	mux.HandleFunc("GET /api/rsi/strategy-versions", s.rsiStrategyVersionList)
	mux.HandleFunc("GET /api/rsi/strategy-versions/{id}", s.rsiStrategyVersionGet)
	mux.HandleFunc("GET /api/rsi/targets", s.rsiTargetList)
	mux.HandleFunc("PUT /api/rsi/targets/{target}/rollback-policy", s.rsiTargetRollbackPolicy)
	mux.HandleFunc("GET /api/rsi/targets/{target}/activations", s.rsiTargetActivations)
	mux.HandleFunc("GET /api/rsi/rollbacks", s.rsiRollbackList)
	mux.HandleFunc("POST /api/rsi/rollbacks/{id}/retry", s.rsiRollbackRetry)
	mux.HandleFunc("POST /api/rsi/targets/{target}/rollback", s.rsiTargetRollback)
	mux.HandleFunc("GET /api/rsi/dreamer", s.rsiDreamerStatus)
	mux.HandleFunc("PUT /api/rsi/dreamer/mode", s.rsiDreamerSetMode)
	mux.HandleFunc("GET /api/rsi/memory/proposals", s.rsiMemoryProposalsList)
	mux.HandleFunc("GET /api/rsi/memory/proposals/{id}", s.rsiMemoryProposalGet)
	mux.HandleFunc("POST /api/rsi/memory/proposals/{id}/approve", s.rsiMemoryProposalAction(db.MemoryProposalApprove))
	mux.HandleFunc("POST /api/rsi/memory/proposals/{id}/reject", s.rsiMemoryProposalAction(db.MemoryProposalReject))
	mux.HandleFunc("POST /api/rsi/memory/proposals/{id}/withdraw", s.rsiMemoryProposalAction(db.MemoryProposalWithdraw))
	mux.HandleFunc("GET /api/rsi/blindspots", s.rsiBlindspotsList)
	mux.HandleFunc("POST /api/rsi/blindspots", s.rsiBlindspotCreate)
	mux.HandleFunc("POST /api/rsi/blindspots/{id}/transition", s.rsiBlindspotTransition)
	mux.HandleFunc("GET /api/rsi/memory/health", s.rsiMemoryHealth)
	mux.HandleFunc("GET /api/rsi/kb", s.rsiKBList)
	mux.HandleFunc("GET /api/rsi/kb/{id}", s.rsiKBGet)
	mux.HandleFunc("POST /api/rsi/kb/{id}/retire", s.rsiKBLifecycle("retire"))
	mux.HandleFunc("POST /api/rsi/kb/{id}/reactivate", s.rsiKBLifecycle("reactivate"))
	mux.HandleFunc("GET /api/rsi/legislation", s.rsiLegislationList)
	mux.HandleFunc("GET /api/rsi/legislation/{id}", s.rsiLegislationGet)
	mux.HandleFunc("PATCH /api/rsi/legislation/{id}", s.rsiLegislationPatch)
	mux.HandleFunc("POST /api/rsi/legislation/{id}/dismiss", s.rsiLegislationDismiss)
	mux.HandleFunc("POST /api/rsi/legislation/{id}/rollback", s.rsiLegislationRollback)
	mux.HandleFunc("GET /api/rsi/learnings", s.rsiLearningsList)
	mux.HandleFunc("POST /api/rsi/learnings/{id}/scope", s.rsiLearningScope)
	mux.HandleFunc("POST /api/rsi/learnings/{id}/expire", s.rsiLearningExpire)
	mux.HandleFunc("GET /api/tasks/{id}/budget", s.rsiTaskBudgetGet)
	mux.HandleFunc("PUT /api/tasks/{id}/budget", s.rsiTaskBudgetPut)
	mux.HandleFunc("GET /api/rsi/experiments", s.rsiExperimentsList)
	mux.HandleFunc("GET /api/rsi/experiments/{intent_id}", s.rsiExperimentGet)
	mux.HandleFunc("GET /api/rsi/lessons", s.rsiLessonsList)
	mux.HandleFunc("POST /api/rsi/lessons/{id}/retire", s.rsiLessonLifecycle("retire"))
	mux.HandleFunc("POST /api/rsi/lessons/{id}/restore", s.rsiLessonLifecycle("restore"))
	mux.HandleFunc("GET /api/rsi/skills/effectiveness", s.rsiSkillEffectiveness)
	mux.HandleFunc("GET /api/rsi/skill-routing-decisions", s.rsiSkillRoutingDecisions)
	mux.HandleFunc("GET /api/rsi/edge/stats", s.rsiEdgeStats)
	mux.HandleFunc("GET /api/rsi/risk-tiers", s.rsiRiskTiers)
	mux.HandleFunc("POST /api/rsi/findings/{id}/risk-tier", s.rsiFindingRiskTier)
	mux.HandleFunc("GET /api/rsi/critic/mode", s.rsiCriticModeGet)
	mux.HandleFunc("PUT /api/rsi/critic/mode", s.rsiCriticModePut)
	mux.HandleFunc("GET /api/rsi/critic/reviews", s.rsiCriticReviewsList)
	mux.HandleFunc("POST /api/rsi/findings/{id}/challenge", s.rsiFindingChallenge)
	mux.HandleFunc("POST /api/rsi/findings/{id}/counterevidence", s.rsiFindingCounterevidence)
	mux.HandleFunc("GET /api/rsi/findings/{id}/acceptance", s.rsiFindingAcceptance)
	mux.HandleFunc("GET /api/rsi/dashboard", s.rsiDashboard)
	mux.HandleFunc("GET /api/rsi/schedules", s.rsiSchedules)
	mux.HandleFunc("POST /api/rsi/schedules", s.rsiSchedules)
	mux.HandleFunc("PUT /api/rsi/schedules/{id}", s.rsiScheduleItem)
	mux.HandleFunc("DELETE /api/rsi/schedules/{id}", s.rsiScheduleItem)
	mux.HandleFunc("POST /api/rsi/schedules/{id}/run", s.rsiScheduleRun)
	mux.HandleFunc("GET /api/rsi/alert-rules", s.rsiAlertRules)
	mux.HandleFunc("POST /api/rsi/alert-rules", s.rsiAlertRules)
	mux.HandleFunc("PUT /api/rsi/alert-rules/{id}", s.rsiAlertRuleItem)
	mux.HandleFunc("DELETE /api/rsi/alert-rules/{id}", s.rsiAlertRuleItem)
	mux.HandleFunc("GET /api/rsi/alerts", s.rsiAlertsList)
	mux.HandleFunc("POST /api/rsi/alerts/{id}/retry", s.rsiAlertRetry)
	mux.HandleFunc("POST /api/rsi/alerts/{id}/resolve", s.rsiAlertResolve)
	mux.HandleFunc("GET /api/rsi/metrics/definitions", s.rsiMetricDefinitions)
	mux.HandleFunc("GET /api/rsi/audit", s.rsiAuditList)
	mux.HandleFunc("GET /api/rsi/automation", s.rsiAutomationGet)
	mux.HandleFunc("POST /api/rsi/automation/pause", s.rsiAutomationPause)
	mux.HandleFunc("PUT /api/rsi/automation/pause", s.rsiAutomationPause)
	mux.HandleFunc("GET /api/skills/{name}/usage", s.fsSkillUsage) // recent calls for a single skill
	mux.HandleFunc("PUT /api/skills/{name}/meta", s.fsUpdateSkillMeta)
	mux.HandleFunc("POST /api/skills/{name}/dirs", s.fsCreateDir)
	mux.HandleFunc("GET /api/skills/{name}/files", s.fsListFiles)
	// {file...} captures path segments including slashes (e.g. scripts/extract.py)
	mux.HandleFunc("GET /api/skills/{name}/files/{file...}", s.fsReadFile)
	mux.HandleFunc("PUT /api/skills/{name}/files/{file...}", s.fsWriteFile)
	mux.HandleFunc("DELETE /api/skills/{name}/files/{file...}", s.fsDeletePath)
	// MCP resource-side visibility (more specific skill routes match first)
	mux.HandleFunc("GET /api/visibility/{kind}/{id}", s.pgResourceVisibility)
	mux.HandleFunc("POST /api/visibility/toggle", s.pgToggleVisibility)
	// Skill visibility (by name, more specific, takes precedence over the wildcard route above)
	mux.HandleFunc("GET /api/visibility/skill/{name}", s.pgSkillVisibility)
	mux.HandleFunc("POST /api/visibility/skill/toggle", s.pgToggleSkillVisibility)
	// LLM multi-profile
	mux.HandleFunc("GET /api/llm/profiles", s.pgListProfiles)
	mux.HandleFunc("POST /api/llm/profiles", s.pgSaveProfile)
	mux.HandleFunc("DELETE /api/llm/profiles/{id}", s.pgDeleteProfile)
	mux.HandleFunc("POST /api/llm/profiles/active", s.pgActivateProfile)
	mux.HandleFunc("GET /api/llm/retry-policy", s.pgGetLLMRetryPolicy)
	mux.HandleFunc("POST /api/llm/retry-policy", s.pgSaveLLMRetryPolicy)
	mux.HandleFunc("GET /api/llm/pool", s.pgLLMPoolStatus)
	mux.HandleFunc("POST /api/llm/pool/reset", s.pgLLMPoolReset)
	mux.HandleFunc("POST /api/llm/models", s.pgListModels)

	// intercept rule management
	mux.HandleFunc("GET /api/intercept/rules", s.interceptListRules)
	mux.HandleFunc("POST /api/intercept/rules", s.interceptCreateRule)
	mux.HandleFunc("PUT /api/intercept/rules/{id}", s.interceptUpdateRule)
	mux.HandleFunc("DELETE /api/intercept/rules/{id}", s.interceptDeleteRule)
	mux.HandleFunc("POST /api/intercept/rules/{id}/toggle", s.interceptToggleRule)

	// asset intercept rule management (global blocklist: domain/IP/URL/CIDR)
	mux.HandleFunc("GET /api/asset-intercept/rules", s.assetInterceptListRules)
	mux.HandleFunc("POST /api/asset-intercept/rules", s.assetInterceptCreateRule)
	mux.HandleFunc("PUT /api/asset-intercept/rules/{id}", s.assetInterceptUpdateRule)
	mux.HandleFunc("DELETE /api/asset-intercept/rules/{id}", s.assetInterceptDeleteRule)
	mux.HandleFunc("POST /api/asset-intercept/rules/{id}/toggle", s.assetInterceptToggleRule)

	mux.HandleFunc("GET /api/intercept/pending", s.interceptListPending)
	mux.HandleFunc("GET /api/intercept/pending/{id}", s.interceptGetOne)
	mux.HandleFunc("POST /api/intercept/pending/{id}/decide", s.interceptDecide)
	mux.HandleFunc("GET /api/intercept/history", s.interceptHistory)
	mux.HandleFunc("GET /api/intercept/history/{id}", s.interceptDetail)
	mux.HandleFunc("GET /api/intercept/history/{id}/execution", s.interceptExecution)
	mux.HandleFunc("GET /api/intercept/task/{taskID}", s.interceptListTaskItems)
	mux.HandleFunc("GET /api/intercept/tool-config", s.interceptGetToolConfig)
	mux.HandleFunc("PUT /api/intercept/tool-config", s.interceptSetToolConfig)
	mux.HandleFunc("GET /api/intercept/judge", s.interceptGetJudgeConfig)
	mux.HandleFunc("PUT /api/intercept/judge", s.interceptSetJudgeConfig)
	mux.HandleFunc("GET /api/intercept/judge/usage", s.interceptJudgeUsage) // cumulative token usage of fallback approval

	// Inbound chat bridges (P2-20): addressed by transport kind; behind the
	// same JWT auth as every other /api route (requireAuth below).
	mux.HandleFunc("GET /api/chat-bridges", s.chatBridgeList)
	mux.HandleFunc("PUT /api/chat-bridges/{kind}", s.chatBridgeSave)
	mux.HandleFunc("POST /api/chat-bridges/{kind}/test", s.chatBridgeTest)

	// /api/* goes through CORS + JWT; everything else is served by the embedded
	// frontend (public — auth is enforced client-side and on the API). With the
	// no-embed build the webui handler just 404s (run `next dev` separately).
	api := cors(csrfProtect(s.requireAuth(mux)))
	root := http.NewServeMux()
	root.Handle("/api/", api)
	// The inbound MCP endpoint has its own bearer-token auth, so it is mounted
	// outside the admin-JWT wrapper and gets CORS only.
	root.Handle("POST /mcp", cors(http.HandlerFunc(s.serveMCP)))
	// OOB callbacks come from third-party systems that will never hold a session, and the
	// API mux is mounted under /api/, so the public callback lives on the root mux.
	root.Handle(oobCallbackPrefix, s.oobCallbackHandler())
	// Loopback-only goroutine profiling. The console only publishes to 127.X
	// and this handler refuses any other source, so an operator debugging a
	// hung request can capture a live stack instead of inferring from logs.
	root.Handle("/debug/pprof/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
			http.Error(w, "loopback only", http.StatusForbidden)
			return
		}
		pprof.Index(w, r)
	}))
	root.Handle("/", s.webuiHandler())
	return gzipMiddleware(slowRequestMiddleware(root))
}

// --- handlers ---

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	body := map[string]any{"ok": true, "service": "obsidra", "version": BuildVersion}
	// A process that is up while Postgres is unreachable is NOT healthy: on
	// 2026-12-27 the API answered 200 here for hours after Postgres died on a
	// full disk, so the login page just hung on "Signing in..." with no signal.
	if s != nil && s.m != nil && s.m.pg != nil && s.m.pg.DB != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		err := s.m.pg.PingContext(ctx)
		cancel()
		if err != nil {
			body["ok"] = false
			body["db"] = "unreachable"
			writeJSON(w, http.StatusServiceUnavailable, body)
			return
		}
	}
	writeJSON(w, 200, body)
}

func (s *Server) stats(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{}
	out["engine_mode"] = "idle"              // spec enum; overridden below when a task is active
	out["llm_configured"] = s.engine.Ready() // is an LLM provider installed at all
	if tr := s.m.Traffic(); tr != nil {
		c, _ := tr.Count()
		out["traffic"] = c
		out["traffic_enabled"] = true
	}
	if counts, err := s.m.Assets().CountsByType(); err == nil {
		total := 0
		for _, n := range counts {
			total += n
		}
		out["assets"] = total
		out["asset_counts"] = counts
	}

	// resolve the task: explicit ?task=<id> binds to that task (so a detail view
	// never silently follows a globally-changed active task); empty = active.
	taskParam := r.URL.Query().Get("task")
	t := s.m.ResolveTask(taskParam)
	if t == nil {
		if taskParam != "" && taskParam != "active" {
			writeErr(w, 404, "task not found")
			return
		}
		writeJSON(w, 200, out) // no task selected: only global fields
		return
	}
	out["llm_configured"] = s.engine.ReadyFor(t)

	st, _ := t.Store.Stats()
	out["exploration"] = st

	// per-task running state + heartbeat (distinct from "LLM configured").
	intents, _ := t.Store.ListByKind(db.KindIntent, 100000)
	inFlight := 0
	for _, in := range intents {
		if in.State == "running" {
			inFlight++
		}
	}
	goals, _ := t.Store.ListByKind(db.KindGoal, 10000)
	goalsMet := 0
	for _, g := range goals {
		if g.State == "met" {
			goalsMet++
		}
	}
	last := s.engine.LastActivity(t.ID)
	paused := s.engine.IsPaused(t.ID)
	activeCalls := s.engine.ActiveLLMCalls(t.ID)
	running := s.engine.ReadyFor(t) && s.engine.Started(t.ID) && !paused
	// A live event-driven engine with no work is healthy idle. Only a persisted
	// running intent without any corresponding LLM call can be considered stalled.
	stalled := running && activeCalls == 0 && inFlight > 0 && last > 0 && time.Now().Unix()-last > 120

	// engine_mode follows the spec enum (exploring|paused|stalled|idle).
	// A task with running worker intents (inFlight > 0) is actively exploring even
	// between LLM streaming calls while workers execute Bash/tool steps.
	engineMode := "idle"
	switch {
	case paused:
		engineMode = "paused"
	case stalled:
		engineMode = "stalled"
	case running && (activeCalls > 0 || inFlight > 0):
		engineMode = "exploring"
	}
	out["engine_mode"] = engineMode

	out["active_task"] = map[string]any{
		"id": t.ID, "description": t.Description, "goal": t.goalText(),
		"running":       running,
		"paused":        paused,
		"engine_mode":   engineMode,
		"in_flight":     inFlight,
		"llm_in_flight": activeCalls,
		"last_activity": last,
		"stalled":       stalled,
		"goals_total":   len(goals),
		"goals_met":     goalsMet,
	}
	writeJSON(w, 200, out)
}

func (s *Server) listTasks(w http.ResponseWriter, r *http.Request) {
	active := ""
	if t := s.m.ActiveTask(); t != nil {
		active = t.ID
	}
	list := s.m.List()
	var (
		metrics         map[int64]db.TaskListMetrics
		archiveBlockers map[int64]int64
		pausedAt        map[int64]int64
		costByTask      map[string]db.TaskCost
		activeTime      map[int64]db.ActiveTime
		wg              sync.WaitGroup
	)
	pg := s.m.PG()
	started := time.Now()
	wg.Add(5)
	go func() {
		defer wg.Done()
		t0 := time.Now()
		metrics, _ = pg.TaskListMetricsAll()
		logPhase("listTasks", "metrics", t0)
	}()
	go func() {
		defer wg.Done()
		t0 := time.Now()
		archiveBlockers, _ = pg.TaskArchiveBlockers()
		logPhase("listTasks", "archive-blockers", t0)
	}()
	// paused_at freezes the run-duration display: a task that has been paused since
	// yesterday must not read as "ran 18h".
	go func() {
		defer wg.Done()
		t0 := time.Now()
		pausedAt, _ = pg.PausedAtByExploration()
		logPhase("listTasks", "paused-at", t0)
	}()
	go func() {
		defer wg.Done()
		t0 := time.Now()
		costByTask, _ = pg.CostByTask()
		logPhase("listTasks", "cost", t0)
	}()
	go func() {
		defer wg.Done()
		t0 := time.Now()
		activeTime, _ = pg.ActiveSecondsByExploration()
		logPhase("listTasks", "active-time", t0)
	}()
	wg.Wait()
	logPhase("listTasks", "total", started)
	dtos := make([]TaskDTO, 0, len(list))
	for _, t := range list {
		dto := taskDTO(t, s.resolvedTaskStatus(t))
		applyTaskArchiveBlocker(&dto, archiveBlockers)
		metric := metrics[t.ExpID]
		dto.Tokens = tokenTotalDTO(metric.Tokens)
		// prefer the live in-memory heartbeat (fresher) and fall back to the
		// persisted max activity time (survives restarts) for run-duration display.
		dto.LastActivity = metric.LastActivity
		if live := s.engine.LastActivity(t.ID); live > dto.LastActivity {
			dto.LastActivity = live
		}
		dto.PausedUnix = pausedAt[t.ExpID]
		if c, ok := costByTask[t.ID]; ok {
			dto.CostUSD = c.CostUSD
			dto.UnpricedCalls = c.UnpricedCalls
		}
		if at, ok := activeTime[t.ExpID]; ok {
			dto.ActiveSeconds = at.Seconds
			dto.ActiveSince = at.Since
		}
		dto.GoalsTotal = metric.Goals.Total
		dto.GoalsMet = metric.Goals.Met
		dto.InFlight = metric.RunningIntents
		dto.Findings = FindingSeverityDTO{
			Critical: metric.Findings.Critical,
			High:     metric.Findings.High,
			Medium:   metric.Findings.Medium,
			Low:      metric.Findings.Low,
		}
		dtos = append(dtos, dto)
	}
	writeJSON(w, 200, map[string]any{"tasks": dtos, "active": active})
}

func (s *Server) resolvedTaskStatus(t *Task) string {
	if t == nil {
		return "created"
	}
	lifecycle := t.lifecycleSnapshot()
	switch {
	case isTerminalStatus(lifecycle.Status):
		return lifecycle.Status
	case lifecycle.Queued:
		return "queued"
	case lifecycle.Paused || s.engine.IsPaused(t.ID):
		return "paused"
	case t.llmStateSnapshot().FailoverState == "chain_exhausted" && s.engine.Started(t.ID):
		// LLM readiness is an execution dependency, not lifecycle state. Keeping
		// an exhausted task running lets the user edit/reset its chain directly.
		return "running"
	case s.engine.ReadyFor(t) && s.engine.Started(t.ID):
		return "running"
	default:
		return "created"
	}
}

func (s *Server) setActive(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if !s.m.SetActive(req.ID) {
		writeErr(w, 404, "task not found")
		return
	}
	// resume the engine for the opened task (idempotent — no-op if already running).
	// Queued task: only mark it active so it can be viewed, do not start the engine (keeps the concurrency cap; reconcile fills the slot).
	if t, ok := s.m.Task(req.ID); ok && !t.lifecycleSnapshot().Queued {
		s.engine.Run(s.ctx, t)
	}
	writeJSON(w, 200, map[string]any{"active": req.ID})
}

// control pauses/resumes a task's autonomous execution (planner + workers).
func (s *Server) control(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	var req struct {
		Action           string `json:"action"`
		KeepMobileLeases bool   `json:"keep_mobile_leases"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Action != "pause" && req.Action != "resume" {
		writeErr(w, 400, "action must be pause|resume")
		return
	}
	result, err := s.applyTaskControlWithOptions(t, req.Action, agent.AbortPausedByUser, req.KeepMobileLeases)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// controlIntent pauses, resumes, or cancels one local worker intent. A running
// worker is always stopped before state mutation/cleanup, preventing tool output
// that arrives after the user action from recreating deleted blackboard records.
func (s *Server) controlIntent(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "Task is being deleted, cannot control intents")
		return
	}
	defer s.engine.decInflight(t.ID)

	iid, err := strconv.ParseInt(r.PathValue("iid"), 10, 64)
	if err != nil || iid <= 0 {
		writeErr(w, 400, "bad intent id")
		return
	}
	var req struct {
		Action string `json:"action"`
		Reason string `json:"reason"` // required for cancel(delete): the deletion reason
		Mode   string `json:"mode"`   // cancel only: soft (default, fake delete) | hard (real delete, cascades to exclusive descendants)
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if req.Action != "pause" && req.Action != "resume" && req.Action != "cancel" {
		writeErr(w, 400, "action must be pause|resume|cancel")
		return
	}

	result, err := s.applyIntentControl(r.Context(), t, iid, req.Action, req.Reason, req.Mode)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// rerunIntent re-runs an intent that did not finish (blocked/exhausted/stopped): set it back to open and a worker
// reclaims it and runs it from scratch (facts/findings/assets already written to the graph are kept); a terminal or paused task is revived along the way.
// Used for "click continue on a failed work item" — one click to retry after a network/LLM hiccup blocked it.
func restoreRerunIntent(t *Task, before *db.Node) error {
	if t == nil || before == nil {
		return fmt.Errorf("missing intent rollback snapshot")
	}
	// DB-3: this rollback runs after this handler reopened the intent, so its
	// expected state is 'open'. A worker that claimed it in between must win:
	// the unconditional SetIntentState used to clobber that live claim back
	// to the snapshot state. CAS open->before.State and report honestly when
	// the intent moved on (the caller surfaces the rollback failure).
	if before.State == "blocked" && before.BlockedReason != "" {
		changed, err := t.Store.CompareAndSetIntentState(before.ID, "open", "blocked")
		if err != nil {
			return err
		}
		if !changed {
			return fmt.Errorf("intent %d changed concurrently; rollback to blocked skipped", before.ID)
		}
		return t.Store.SetIntentBlockedReason(before.ID, before.BlockedReason)
	}
	changed, err := t.Store.CompareAndSetIntentState(before.ID, "open", before.State)
	if err != nil {
		return err
	}
	if !changed {
		return fmt.Errorf("intent %d changed concurrently; rollback to %s skipped", before.ID, before.State)
	}
	return nil
}

func (s *Server) rerunIntent(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	iid, err := strconv.ParseInt(r.PathValue("iid"), 10, 64)
	if err != nil {
		writeErr(w, 400, "bad intent id")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "Task is being deleted, cannot re-run intents")
		return
	}
	defer s.engine.decInflight(t.ID)
	before, err := t.Store.GetNode(iid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	reopened, err := t.Store.ReopenIntent(iid)
	if err != nil {
		var be *db.BudgetExhaustedError
		if errors.As(err, &be) {
			writeErr(w, 409, err.Error())
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	if !reopened {
		writeErr(w, 409, "Intent is not in a re-runnable state (only blocked/exhausted/stopped can be re-run)")
		return
	}
	queued, err := s.admitTask(t, "resume")
	if err != nil {
		if rollbackErr := restoreRerunIntent(t, before); rollbackErr != nil {
			err = fmt.Errorf("%w; restore intent %d after admission failure: %v", err, iid, rollbackErr)
		}
		writeErr(w, 500, err.Error())
		return
	}
	log.Printf("[task] #%s intent #%d reopened (re-run)", t.ID, iid)
	writeJSON(w, 200, map[string]any{"id": t.ID, "reopened": iid, "queued": queued})
}

// rerunBlocked batch re-runs every blocked intent in this task (useful when one network/LLM outage blocked many
// and you want to retry them all at once); sets them back to open and revives the task; returns how many were reopened.
func (s *Server) rerunBlocked(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "Task is being deleted, cannot re-run intents")
		return
	}
	defer s.engine.decInflight(t.ID)
	intents, err := t.Store.ListByKind(db.KindIntent, 1000000)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	before := make([]*db.Node, 0)
	for _, intent := range intents {
		if intent.State == "blocked" {
			copy := *intent
			before = append(before, &copy)
		}
	}
	n, err := t.Store.ReopenBlockedIntents()
	if err != nil {
		var be *db.BudgetExhaustedError
		if errors.As(err, &be) {
			writeErr(w, 409, err.Error())
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	queued := false
	if n > 0 {
		queued, err = s.admitTask(t, "resume")
		if err != nil {
			rollbackErrors := make([]string, 0)
			for _, intent := range before {
				if rollbackErr := restoreRerunIntent(t, intent); rollbackErr != nil {
					rollbackErrors = append(rollbackErrors, fmt.Sprintf("intent %d: %v", intent.ID, rollbackErr))
				}
			}
			if len(rollbackErrors) > 0 {
				err = fmt.Errorf("%w; restore blocked intents after admission failure: %s", err, strings.Join(rollbackErrors, "; "))
			}
			writeErr(w, 500, err.Error())
			return
		}
		log.Printf("[task] #%s batch-reopened %d blocked intents", t.ID, n)
	}
	writeJSON(w, 200, map[string]any{"id": t.ID, "reopened": n, "queued": queued})
}

// getLLM returns the current LLM config (key never exposed).
func (s *Server) getLLM(w http.ResponseWriter, r *http.Request) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	writeJSON(w, 200, map[string]any{
		"configured":       s.llmOn,
		"provider":         s.llmCfg.Provider(),
		"model":            s.llmCfg.Model,
		"base_url":         s.llmCfg.BaseURL,
		"proxy":            s.llmCfg.Proxy,
		"key_set":          s.llmCfg.APIKey != "",
		"rate_per_second":  s.llmCfg.RatePerSecond,
		"rate_per_minute":  s.llmCfg.RatePerMinute,
		"context_window_k": s.llmCfg.ContextWindowK,
		"thinking_type":    s.llmCfg.ThinkingType,
		"reasoning_effort": s.llmCfg.ReasoningEffort,
	})
}

// setLLM configures the LLM at runtime. A blank api_key keeps the existing key.
func (s *Server) setLLM(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Provider        string  `json:"provider"`
		Model           string  `json:"model"`
		BaseURL         string  `json:"base_url"`
		Proxy           string  `json:"proxy"`
		APIKey          string  `json:"api_key"`
		RatePerSecond   float64 `json:"rate_per_second"`
		RatePerMinute   float64 `json:"rate_per_minute"`
		ContextWindowK  int     `json:"context_window_k"`
		ThinkingType    string  `json:"thinking_type"`
		ReasoningEffort string  `json:"reasoning_effort"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	cfg := agent.ConfigFrom(req.Provider, req.Model, req.BaseURL, req.APIKey, req.Proxy)
	cfg.RatePerSecond, cfg.RatePerMinute = req.RatePerSecond, req.RatePerMinute
	cfg.ThinkingType = req.ThinkingType
	cfg.ReasoningEffort = req.ReasoningEffort
	if k := req.ContextWindowK; k > 0 { // 0 = keep default (200K); cap at 1M
		if k > 1000 {
			k = 1000
		}
		cfg.ContextWindowK = k
	}
	if cfg.APIKey == "" {
		s.cfgMu.Lock()
		cfg.APIKey = s.llmCfg.APIKey // keep existing key if not re-entered
		s.cfgMu.Unlock()
	}
	if cfg.APIKey == "" {
		writeErr(w, 400, "api_key required")
		return
	}
	if s.profileProxyUsesTargetCapture(&db.LLMProfile{Proxy: cfg.Proxy}) {
		writeErr(w, 400, "LLM proxy must not be the target capture proxy; model-provider traffic must stay off the target recorder")
		return
	}
	// Validate provider construction before persisting it as the active profile.
	if _, err := cfg.NewProvider(); err != nil {
		writeErr(w, 400, "provider init failed: "+err.Error())
		return
	}
	if err := s.saveLLMConfig(cfg); err != nil {
		writeErr(w, 500, "persist provider failed: "+err.Error())
		return
	}
	s.invalidateProfileAgents()
	if _, ok := s.loadLLMConfig(); !ok {
		writeErr(w, 500, "saved provider is unavailable")
		return
	}
	if err := s.applyLLM(cfg); err != nil {
		writeErr(w, 400, "provider init failed: "+err.Error())
		return
	}
	log.Printf("[engine] LLM configured via UI: %s / %s", cfg.Provider(), cfg.Model)
	s.getLLM(w, r)
}

// testLLM makes a real minimal completion to verify the config works.
func (s *Server) testLLM(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Provider         string `json:"provider"`
		Model            string `json:"model"`
		BaseURL          string `json:"base_url"`
		Proxy            string `json:"proxy"`
		APIKey           string `json:"api_key"`
		ThinkingType     string `json:"thinking_type"`
		ReasoningEffort  string `json:"reasoning_effort"`
		ProfileID        *int64 `json:"profile_id"`         // pass when testing a stored profile: if api_key is empty, use its stored key
		Streaming        *bool  `json:"streaming"`          // omitted = streaming, same defaults as when saving a profile
		SessionHeaderKey string `json:"session_header_key"` // non-empty = also send this custom session header during the test, with a one-off random session id
		// Session-affinity modes (ARTEX llmpolicy port); pointers preserve
		// omitted vs explicit, mirroring ARTEX resolveAffinityInput.
		SessionHeaderMode   *string `json:"session_header_mode"`
		SessionRecoveryMode *string `json:"session_recovery_mode"`
		PromptCacheKeyMode  *string `json:"prompt_cache_key_mode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// Resolve a stored profile before applying ConfigFrom defaults. Otherwise an
	// empty form silently becomes Anthropic/Claude even when the selected profile
	// is OpenAI-compatible. Explicit form fields still take precedence, so the
	// same endpoint tests both a saved profile and unsaved edits to it.
	var stored *db.LLMProfile
	if req.ProfileID != nil {
		stored, _ = s.m.pg.ProfileByID(*req.ProfileID)
	}
	provider, model, baseURL, apiKey, proxy := req.Provider, req.Model, req.BaseURL, req.APIKey, req.Proxy
	if stored != nil {
		if strings.TrimSpace(provider) == "" {
			provider = stored.Format
		}
		if strings.TrimSpace(model) == "" {
			model = stored.Model
		}
		if strings.TrimSpace(baseURL) == "" {
			baseURL = stored.BaseURL
		}
		if strings.TrimSpace(apiKey) == "" {
			apiKey = stored.APIKey
		}
		if strings.TrimSpace(proxy) == "" {
			proxy = stored.Proxy
		}
	}
	cfg := agent.ConfigFrom(provider, model, baseURL, apiKey, proxy)
	// mirror production: send the SAME thinking params so a provider that rejects the
	// reasoning_effort/thinking field fails the test too (no false "test ok, run 400").
	cfg.ThinkingType = req.ThinkingType
	if stored != nil && cfg.ThinkingType == "" {
		cfg.ThinkingType = stored.ThinkingType
	}
	cfg.ReasoningEffort = req.ReasoningEffort
	if stored != nil && cfg.ReasoningEffort == "" {
		cfg.ReasoningEffort = stored.ReasoningEffort
	}
	// Likewise the transport mode follows that profile's choice: endpoints that support only one channel must be
	// surfaced here rather than discovering in the conversation that "the config that passed the test cannot actually run".
	if req.Streaming != nil {
		cfg.Stream = *req.Streaming
	} else if stored != nil {
		cfg.Stream = stored.Streaming
	}
	// The custom session header name also follows that profile: when non-empty the test request sends it too (value is a one-off random session id,
	// see TestConnection). Endpoints such as opencode zen that require x-opencode-session fail
	// with a 400 without it, so the test path must send it too; otherwise "chat works, test returns 400".
	cfg.SessionHeaderKey = req.SessionHeaderKey
	if stored != nil && cfg.SessionHeaderKey == "" {
		cfg.SessionHeaderKey = stored.SessionHeaderKey
	}
	// Affinity modes follow the stored profile; an explicit header in the form
	// means Custom (unless a mode is also sent), then explicit mode fields win.
	if stored != nil {
		cfg.Options = stored.Options
	}
	if req.SessionHeaderKey != "" {
		cfg.Options.SessionHeaderMode = llmpolicy.Custom
	}
	if req.SessionHeaderMode != nil {
		cfg.Options.SessionHeaderMode = *req.SessionHeaderMode
	}
	if req.SessionRecoveryMode != nil {
		cfg.Options.SessionRecoveryMode = *req.SessionRecoveryMode
	}
	if req.PromptCacheKeyMode != nil {
		cfg.Options.PromptCacheKeyMode = *req.PromptCacheKeyMode
	}
	if normalized, nerr := cfg.Options.Normalize(cfg.SessionHeaderKey); nerr != nil {
		writeErr(w, 400, nerr.Error())
		return
	} else {
		cfg.Options = normalized
	}
	if s.profileProxyUsesTargetCapture(&db.LLMProfile{Proxy: cfg.Proxy}) {
		writeJSON(w, 200, map[string]any{
			"ok":    false,
			"error": "LLM proxy is the target capture proxy; model-provider traffic must stay off the target recorder",
			"code":  "capture_proxy_conflict",
			"hint":  "Use a different proxy for model providers or clear the profile proxy; the target recording proxy is reserved for captured target traffic.",
		})
		return
	}
	// If no key was available from either the form or a stored profile, retain the
	// legacy fallback to the global active configuration.
	if cfg.APIKey == "" {
		s.cfgMu.Lock()
		cfg.APIKey = s.llmCfg.APIKey
		s.cfgMu.Unlock()
	}
	if cfg.APIKey == "" {
		d := providerDiagnosis{Code: DiagAuthMissing,
			Hint: "This profile has no API key. Paste one; the field can stay empty only when a key is already stored."}
		writeJSON(w, 200, map[string]any{"ok": false, "error": "No API Key provided", "code": d.Code, "hint": d.Hint})
		return
	}
	// Retry settings are NOT applied to the connection test: the test has a hard 30s timeout, and stacking the configured retry count/long intervals on top
	// only turns a working endpoint into a "timeout failure". The test answers "is this endpoint reachable", while retry pacing
	// is a runtime concern.
	lat, reply, err := agent.TestConnection(r.Context(), cfg)
	if err != nil {
		// Classify once here so the UI renders a code and an instruction instead of
		// pattern-matching provider prose (see llm_diagnose.go).
		d := diagnoseProviderError(err.Error())
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error(), "code": d.Code, "hint": d.Hint})
		return
	}
	// Return the model's actual reply so "test passed" is verifiable: you can see it really spoke, not just an HTTP 200.
	writeJSON(w, 200, map[string]any{
		"ok": true, "latency_ms": lat.Milliseconds(), "model": cfg.Model, "reply": truncateReply(reply),
	})
}

// truncateReply clips a connection-test reply for display. A model told to answer
// "OK" can still ramble (or think out loud); the UI only needs enough to show it
// really said something. Rune-based so multibyte text never splits mid-character.
func truncateReply(s string) string {
	const max = 200
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

type createTaskReq struct {
	Name                  string   `json:"name,omitempty"` // optional task name; omitted/empty = unnamed
	CategoryID            *int64   `json:"category_id,omitempty"`
	Description           string   `json:"description"`
	Goal                  string   `json:"goal"`
	LLMProfileID          *int64   `json:"llm_profile_id,omitempty"`    // LLM profile to run this task; omitted/null = use the active profile
	LLMProfileIDs         []int64  `json:"llm_profile_ids,omitempty"`   // ordered task-level profile chain; the first entry takes effect initially
	SourceTaskIDs         []string `json:"source_task_ids,omitempty"`   // source tasks inherited directly and read-only
	CompanyIDs            []int64  `json:"company_ids,omitempty"`       // associate a company scope and snapshot its current assets; does not copy assets or force intents
	TimeoutSeconds        int      `json:"timeout_seconds"`             // task-level timeout (seconds); 0/omitted = unlimited
	NoResultSeconds       int      `json:"no_result_seconds"`           // stop when no qualifying finding landed for this many seconds; 0/omitted = off, floored at 60
	EgressProxies         []string `json:"egress_proxies,omitempty"`    // per-task egress proxy pool; omitted = instance-wide pool or direct
	JumpHost              string   `json:"jump_host,omitempty"`         // mandatory egress: proxy URL or "ssh user@host"
	JumpPassword          string   `json:"jump_password,omitempty"`     // SSH password; sealed at rest, never returned
	GatewayID             string   `json:"gateway_id,omitempty"`        // optional HackerOne Gateway id ("auto" default, "none" to disable, or explicit slug like "ebay")
	PlanHeartbeatSeconds  int      `json:"plan_heartbeat_seconds"`      // planner heartbeat interval (seconds); 0/omitted = default 600 (10min); floor = default = 600, lower values are raised to 600
	SeedFirstIntent       *bool    `json:"seed_first_intent,omitempty"` // dispatch one seed intent immediately at creation (content = description + goal) so a worker can start without waiting for the first planner round; omitted/null = off by default, using the standard plan-then-execute flow. Only an explicit true enables it (saves the pre-start planner round when one work item solves the task).
	AccountIdentity       string   `json:"account_identity,omitempty"`
	ResearcherAliasFamily string   `json:"researcher_alias_family,omitempty"` // which alias family an opted-in task uses: omitted = hackerone, "bugcrowd" = forward-bot relay  // per-task test-account identity: omitted = default (disposable mail.tm); "researcher_alias" opts THIS task into the derived researcher alias for a program that explicitly requires it. Fixed at creation.
	CoverageEnabled       *bool    `json:"coverage_enabled,omitempty"`        // asset coverage feature; omitted/null = on (true) by default. false = disable coverage computation/display/automatic scope accumulation + hide add_task_scope/list_untested_assets. Company association is unaffected.
	// InterceptRules task-level asset block/allow rules (entered at creation, stored in task_intercept_rules, not in the global table).
	InterceptRules []taskInterceptRuleReq `json:"intercept_rules,omitempty"`
}

func (s *Server) createTask(w http.ResponseWriter, r *http.Request) {
	var req createTaskReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if strings.TrimSpace(req.Description) == "" && strings.TrimSpace(req.Goal) == "" {
		writeErr(w, 400, "add a target or description (the goal is optional and generated from it)")
		return
	}
	if len(req.LLMProfileIDs) == 0 && req.LLMProfileID != nil {
		req.LLMProfileIDs = []int64{*req.LLMProfileID}
	}
	if err := s.validateTaskProfileIDs(req.LLMProfileIDs); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.TimeoutSeconds < 0 {
		req.TimeoutSeconds = 0
	}
	if len(req.SourceTaskIDs) > db.MaxTaskSourceCount {
		writeErr(w, 400, fmt.Sprintf("At most %d source tasks can be linked", db.MaxTaskSourceCount))
		return
	}
	sourceIDs := make([]int64, 0, len(req.SourceTaskIDs))
	seenSources := map[int64]bool{}
	for _, raw := range req.SourceTaskIDs {
		id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil || id <= 0 || seenSources[id] {
			writeErr(w, 400, "invalid or duplicate source task id")
			return
		}
		if _, ok := s.m.Task(strconv.FormatInt(id, 10)); !ok {
			writeErr(w, 400, fmt.Sprintf("source task #%d does not exist", id))
			return
		}
		seenSources[id] = true
		sourceIDs = append(sourceIDs, id)
	}
	companyIDs, err := db.NormalizeTaskCompanyIDs(req.CompanyIDs)
	if err != nil {
		writeErr(w, 400, fmt.Sprintf("invalid company association: at most %d valid companies", db.MaxTaskCompanyCount))
		return
	}
	req.CompanyIDs = companyIDs
	if err := validateEgressProxies(req.EgressProxies); err != nil {
		writeErr(w, 400, "invalid task egress proxy: "+err.Error())
		return
	}
	accountIdentity, identityErr := account.NormalizeIdentity(req.AccountIdentity)
	if identityErr != nil {
		writeErr(w, 400, "invalid task test-account identity: "+identityErr.Error())
		return
	}
	aliasFamily, familyErr := account.NormalizeAliasFamily(req.ResearcherAliasFamily)
	if familyErr != nil {
		writeErr(w, 400, "invalid task researcher alias family: "+familyErr.Error())
		return
	}
	// A family is meaningless without the opt-in, and accepting it silently would look like
	// the task had opted in. Refuse instead of ignoring it.
	if accountIdentity != account.IdentityResearcherAlias && strings.TrimSpace(req.ResearcherAliasFamily) != "" {
		writeErr(w, 400, "researcher_alias_family requires account_identity=researcher_alias")
		return
	}
	req.JumpHost = strings.TrimSpace(req.JumpHost)
	if req.JumpHost == "" {
		if gwProxy, _, gwErr := s.resolveAndEnsureGatewayForTask(r.Context(), req.GatewayID, req.Description, req.Goal); gwErr != nil {
			writeErr(w, 502, gwErr.Error())
			return
		} else if gwProxy != "" {
			req.JumpHost = gwProxy
		}
	}
	if req.JumpHost != "" {
		if err := validateJumpHost(req.JumpHost, req.JumpPassword); err != nil {
			writeErr(w, 400, "invalid jump host: "+err.Error())
			return
		}
	}
	interceptRules, err := buildTaskInterceptRules(req.InterceptRules)
	if err != nil {
		writeErr(w, 400, "invalid task-level intercept rule: "+err.Error())
		return
	}
	// Deterministic goal modes resolve BEFORE the row exists: a targets-only description is
	// created with its real default goal, so the task is never born goal-less.
	plan := agent.PlanGoal(req.Goal, req.Description)
	if plan.Mode == agent.GoalModeDefault {
		req.Goal = plan.Text
	}
	t, err := s.m.CreateTaskWithOptions(req.Description, req.Goal, db.TaskCreateOptions{
		Name: strings.TrimSpace(req.Name), CategoryID: req.CategoryID,
		SourceTaskIDs: sourceIDs, CompanyIDs: req.CompanyIDs, LLMProfileIDs: req.LLMProfileIDs,
		TimeoutSeconds: req.TimeoutSeconds, NoResultSeconds: req.NoResultSeconds, EgressProxies: req.EgressProxies,
		JumpHost: req.JumpHost, JumpPasswordEnc: encryptJumpPassword(s.jumpKey, req.JumpPassword),
		PlanHeartbeatSeconds: req.PlanHeartbeatSeconds,
		CoverageEnabled:      req.CoverageEnabled,
		AccountIdentity:      accountIdentity,
		AliasFamily:          aliasFamily,
		InterceptRules:       interceptRules,
	})
	if err != nil {
		if errors.Is(err, db.ErrTaskCategoryInvalid) || errors.Is(err, db.ErrTaskCategoryNotFound) {
			writeErr(w, 400, "task category does not exist or is invalid")
			return
		}
		if errors.Is(err, db.ErrTaskCompanyIDsInvalid) || errors.Is(err, db.ErrTaskCompanyNotFound) {
			writeErr(w, 400, "associated company does not exist or is invalid")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	log.Printf("[task] new task #%s «%s» goal: %s", t.ID, req.Description, req.Goal)
	s.ensureTaskJump(t)
	s.ensureTaskEgressPool(t)
	// Shared post-create flow (seed + seed intent + background goal decomposition + engine.Run), reused by spawn_task.
	// launchTask is asynchronous internally and does not block the UI — goal decomposition proceeds visibly in the background.
	s.launchTask(t, req.Description+" "+req.Goal, req.SeedFirstIntent != nil && *req.SeedFirstIntent)
	go s.seedGoalsAtCreation(t)
	writeJSON(w, 201, taskDTO(t, s.resolvedTaskStatus(t)))
}

func (s *Server) validateTaskProfileIDs(ids []int64) error {
	seen := map[int64]bool{}
	for _, id := range ids {
		if id <= 0 || seen[id] {
			return fmt.Errorf("invalid or duplicate LLM profile id")
		}
		seen[id] = true
		if _, ok := s.loadProfileConfig(id); !ok {
			return fmt.Errorf("LLM profile #%d does not exist or has no API Key set", id)
		}
	}
	return nil
}

func (s *Server) updateTaskLLMProfiles(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	// The chain can be changed in any lifecycle state (including terminal): the Main Agent conversation keeps using this chain after the task ends,
	// and not switching chains when a model is unavailable would lock the interaction on a completed task too.
	before := t.llmStateSnapshot()
	var req struct {
		LLMProfileIDs      []int64 `json:"llm_profile_ids"`
		ActiveLLMProfileID *int64  `json:"active_llm_profile_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if err := s.validateTaskProfileIDs(req.LLMProfileIDs); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	active := int64(0)
	if req.ActiveLLMProfileID != nil {
		active = *req.ActiveLLMProfileID
	}
	reopened, err := s.m.ReplaceTaskLLMProfiles(t.ID, req.LLMProfileIDs, active)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// Profile edits affect only subsequent LLM calls. Existing in-flight calls
	// retain their provider. Concurrency reconciliation treats ActiveLLMCalls as a
	// live slot and postpones an unavailable task's pause/queue transition until
	// the call returns; a nudge lets an idle running task resume promptly.
	t.Notify()
	go s.reconcileConcurrency()
	llmState := t.llmStateSnapshot()
	result := map[string]any{
		"id": t.ID, "llm_profile_ids": llmState.ProfileIDs,
		"active_llm_profile_id": llmState.ActiveID,
		"llm_failover_state":    llmState.FailoverState, "reopened_intents": reopened,
	}
	if !sameOptionalID(before.ActiveID, llmState.ActiveID) {
		event := s.emitManualTaskLLMSwitch(t, before.ActiveID, llmState.ActiveID)
		result["switch_event"] = activityDTO(event)
	}
	writeJSON(w, 200, result)
}

var (
	reURL    = regexp.MustCompile(`https?://[^\s'"]+`)
	reIPPort = regexp.MustCompile(`\b((?:\d{1,3}\.){3}\d{1,3})(?::(\d{1,5}))?`)
	reDomain = regexp.MustCompile(`\b((?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,})(?::(\d{1,5}))?`)
)

// parseTarget extracts a target (scheme, host, port) from free text, supporting
// full URLs, IP[:port] and domain[:port]. ok=false when nothing parseable.
func parseTarget(text string) (scheme, host string, port int, ok bool) {
	text = strings.TrimSpace(text)
	if m := reURL.FindString(text); m != "" {
		if u, err := url.Parse(m); err == nil && u.Hostname() != "" {
			scheme = strings.ToLower(u.Scheme)
			host = strings.ToLower(u.Hostname())
			port = portOr(u.Port(), defaultPort(scheme))
			return scheme, host, port, true
		}
	}
	if m := reIPPort.FindStringSubmatch(text); m != nil {
		host = m[1]
		port = portOr(m[2], 80)
		return schemeForPort(port), host, port, true
	}
	if m := reDomain.FindStringSubmatch(text); m != nil {
		host = strings.ToLower(m[1])
		if m[2] == "" {
			return "https", host, 443, true
		}
		port = portOr(m[2], 443)
		return schemeForPort(port), host, port, true
	}
	return "", "", 0, false
}

func portOr(s string, d int) int {
	if n, err := strconv.Atoi(s); err == nil && n > 0 {
		return n
	}
	return d
}
func defaultPort(scheme string) int {
	if scheme == "http" {
		return 80
	}
	return 443
}
func schemeForPort(p int) string {
	if p == 443 || p == 8443 {
		return "https"
	}
	return "http"
}

// llmHost returns the host of the configured LLM endpoint (to keep it out of scope).
func (s *Server) llmHost() string {
	s.cfgMu.Lock()
	base := s.llmCfg.BaseURL
	s.cfgMu.Unlock()
	if base == "" {
		return ""
	}
	if u, err := url.Parse(base); err == nil {
		return strings.ToLower(u.Hostname())
	}
	return ""
}

func (s *Server) seed(t *Task, text string) {
	// Prefer what the task explicitly declared in scope over prose: descriptions of
	// bug-bounty programs link to the platform page, which is not the target.
	if taskID, err := strconv.ParseInt(t.ID, 10, 64); err == nil && taskID > 0 {
		if as := s.m.Assets(); as != nil {
			if scopes, serr := as.ListTaskScope(taskID); serr == nil {
				if host := scopeSeedHost(scopes); host != "" {
					text = "https://" + host
				}
			}
		}
	}
	scheme, host, port, ok := parseTarget(text)
	if !ok {
		log.Printf("[seed] task %s: could not parse a target host/IP from %q, not creating a site (configure the scope manually)", t.ID, text)
		return
	}
	// Never seed mobile package filenames (.apk/.xapk/.apks/.ipa) or Android emulator
	// host-proxy loopback (10.0.2.2) as web target sites.
	lowHost := strings.ToLower(host)
	if lowHost == "10.0.2.2" || strings.HasSuffix(lowHost, ".apk") || strings.HasSuffix(lowHost, ".xapk") ||
		strings.HasSuffix(lowHost, ".apks") || strings.HasSuffix(lowHost, ".ipa") {
		log.Printf("[seed] task %s: skipping non-web mobile artifact/proxy host %q as target site", t.ID, host)
		return
	}
	if isProgramPlatformHost(host) {
		log.Printf("[seed] task %s: refusing to seed program-platform host %q; waiting for the declared scope", t.ID, host)
		return
	}
	// P0-1 guard: never treat the configured LLM gateway as a target.
	if gw := s.llmHost(); gw != "" && host == gw {
		log.Printf("[seed] task %s: target %q is an LLM gateway, refusing it as a pentest target", t.ID, host)
		return
	}

	u := scheme + "://" + host
	if !(scheme == "https" && port == 443) && !(scheme == "http" && port == 80) {
		u += ":" + strconv.Itoa(port)
	}
	var rootID int64
	if as := s.m.Assets(); as != nil {
		taskID, _ := strconv.ParseInt(t.ID, 10, 64)
		if net.ParseIP(host) != nil {
			rootID, _ = as.UpsertIP(db.UpsertIPReq{IP: host, TaskID: taskID})
		} else if scheme == "https" || scheme == "http" {
			rootID, _ = as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: u, TaskID: taskID})
		} else {
			rootID, _ = as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: host, TaskID: taskID})
		}
		if rootID > 0 {
			_ = as.SetTaskAssetSource(taskID, rootID, "task", "initialized from the task description or goal", nil)
			// Promote the operator-supplied initial target's task_scope row from
			// 'auto' to 'manual' so later AddTaskDependencyScope calls cannot
			// accidentally de-authorize the task's own primary target.
			if s.m.pg != nil && host != "" {
				// XC-12: if this promotion fails the primary target stays
				// 'auto' and a later dependency-scope write can de-authorize
				// it — log loudly instead of swallowing the Exec error.
				if _, err := s.m.pg.Exec(`UPDATE task_scope SET source='manual' WHERE task_id=$1 AND lower(domain)=lower($2) AND source='auto'`, taskID, host); err != nil {
					log.Printf("[server] task_scope manual promotion (task %d host %s): %v", taskID, host, err)
				}
			}
		}
	}
	// anchor the seeded assets to this task's begin root as lineage/provenance
	// (the asset graph is global and shared; anchoring no longer gates reads).
	if rootID > 0 {
		if begin, _ := t.Store.OriginFactID(); begin > 0 {
			_ = t.Store.Anchor(begin, rootID)
		}
	}
	log.Printf("[seed] task %s: target site %s", t.ID, u)
	// Do not Notify here: whether the first round triggers is decided uniformly by engine.Run's HasActiveIntent (a task with a seed intent
	// skips the first round). seed runs before Run, so Notifying here buffers onto the channel and the plannerLoop
	// consumes it at startup, bypassing Run's gate → a seeded task would still trigger the first round by mistake.
}

// seedFirstIntent writes ONE open intent (summary = description + goal) into the task's
// frontier at creation, so a worker can claim and run it immediately without first
// waiting a planner round. Mirrors a planner top-level intent: it links from the
// origin fact (RelDerivedFrom) so it still traces back to a fact node. Best-effort —
// a failure just falls back to the normal planner-driven flow.
func (s *Server) seedFirstIntent(t *Task) {
	summary := fmt.Sprintf("Complete the task goal: %s (task: %s)", t.goalText(), t.Description)
	id, err := t.Store.AddIntent(map[string]any{"summary": summary}, 8, nil, "seed")
	if err != nil {
		log.Printf("[seed] task %s: failed to dispatch seed intent: %v", t.ID, err)
		return
	}
	if origin, _ := t.Store.OriginFactID(); origin > 0 {
		_ = t.Store.Link(origin, db.RelDerivedFrom, id)
	}
	log.Printf("[seed] task %s: dispatched seed intent #%d", t.ID, id)
}

func (s *Server) getTask(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	dto := taskDTO(t, s.resolvedTaskStatus(t))
	// taskDTO carries only lifecycle fields. Hydrate the same aggregates as the
	// list endpoint; otherwise detail views see zero tokens/goals/findings even
	// though the list has already computed the real values.
	t0 := time.Now()
	metrics, _ := s.m.PG().TaskListMetricsAll()
	logPhase("getTask", "metrics", t0)
	metric := metrics[t.ExpID]
	dto.Tokens = tokenTotalDTO(metric.Tokens)
	if cost, err := s.m.PG().TaskCostFor(t.ID); err == nil {
		dto.CostUSD = cost.CostUSD
		dto.UnpricedCalls = cost.UnpricedCalls
	}
	dto.LastActivity = metric.LastActivity
	if live := s.engine.LastActivity(t.ID); live > dto.LastActivity {
		dto.LastActivity = live
	}
	dto.GoalsTotal = metric.Goals.Total
	dto.GoalsMet = metric.Goals.Met
	dto.InFlight = metric.RunningIntents
	dto.Findings = FindingSeverityDTO{
		Critical: metric.Findings.Critical,
		High:     metric.Findings.High,
		Medium:   metric.Findings.Medium,
		Low:      metric.Findings.Low,
	}
	t1 := time.Now()
	archiveBlockers, _ := s.m.PG().TaskArchiveBlockers()
	logPhase("getTask", "archive-blockers", t1)
	applyTaskArchiveBlocker(&dto, archiveBlockers)
	// taskDTO carries only lifecycle fields; the detail timer also needs the paused/
	// active clock state that listTasks hydrates in batch. Without these fields a
	// paused task's detail page kept counting from created_at (and counted the
	// wall-clock budget down) while the task was actually frozen.
	if pausedAt, err := s.m.PG().TaskPausedAt(t.ExpID); err == nil {
		dto.PausedUnix = pausedAt
	}
	if active, err := s.m.PG().TaskActiveTime(t.ExpID); err == nil {
		dto.ActiveSeconds = active.Seconds
		dto.ActiveSince = active.Since
	}
	writeJSON(w, 200, dto)
}

// taskCoverage returns a task's rough asset test coverage (denominator/tested/backlog).
func (s *Server) taskCoverage(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store is not enabled")
		return
	}
	// Coverage feature disabled → short-circuit with {enabled:false}; the frontend hides the coverage card/progress accordingly.
	if !t.CoverageEnabled {
		writeJSON(w, 200, &db.Coverage{Enabled: false, ByType: []db.CoverageByType{}})
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	cov, err := as.TaskCoverageWithSources(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	cov.Enabled = true
	// T098: expose the shared advisory risk-tier projection on the coverage read
	// path (additive; failures are logged and never fail coverage).
	if pg := s.rsiDB(); pg != nil {
		if proj, perr := pg.RiskTierProjection(r.Context()); perr == nil {
			cov.RiskTiers = &proj
		} else {
			log.Printf("[coverage] risk tier projection failed task=%d: %v", taskID, perr)
		}
	}
	writeJSON(w, 200, cov)
}

// taskCoverageGraph returns the force-directed asset coverage graph for a task:
// all in-scope assets (per type) + the connecting root domain/company nodes, each carrying tested/in_scope.
func (s *Server) taskCoverageGraph(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store is not enabled")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	g, err := as.BuildCoverageGraph(taskID, t.ExpID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, g)
}

// taskAssetRefs returns the intents / facts / findings in this task anchored to a
// given asset id — powers the coverage-graph node drawer's "Related intents / Related facts".
func (s *Server) taskAssetRefs(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	assetID, _ := strconv.ParseInt(r.URL.Query().Get("asset_id"), 10, 64)
	if assetID <= 0 {
		writeErr(w, 400, "asset_id is required")
		return
	}
	refs, err := t.Store.AssetRefsWithSources(assetID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	intents := []CoverageAssetRefDTO{}
	facts := []CoverageAssetRefDTO{}
	findings := []CoverageAssetRefDTO{}
	for _, ref := range refs {
		dto := coverageAssetRefDTO(ref)
		switch ref.Kind {
		case "intent":
			intents = append(intents, dto)
		case "fact":
			facts = append(facts, dto)
		case "finding":
			findings = append(findings, dto)
		}
	}
	writeJSON(w, 200, map[string]any{"intents": intents, "facts": facts, "findings": findings})
}

// taskScopeList returns a task's scope rows (coverage denominator sources).
func (s *Server) taskScopeList(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store is not enabled")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	rows, err := as.ListTaskScopeWithSources(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"scope": rows})
}

func (s *Server) taskScopeAdd(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store is not enabled")
		return
	}
	var body struct {
		Kind   string `json:"kind"`
		Value  string `json:"value"`
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	ts, err := as.AddAgentScope(taskID, body.Kind, body.Value, body.Reason, "manual")
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// A scope row added mid-run must also arm the wire-level program policy for the
	// new host (mandatory researcher headers + per-host RPS), otherwise a limit stated
	// in the description is only enforced for hosts present at task launch.
	applyTaskPolicyRuntime(s.m.pg, as, s.m.traffic, t)
	writeJSON(w, 200, ts)
}

func (s *Server) taskScopeDelete(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store is not enabled")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	scopeID, err := strconv.ParseInt(r.PathValue("sid"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid scope id")
		return
	}
	deleted, err := as.DeleteTaskScope(taskID, scopeID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !deleted {
		writeErr(w, 404, "scope row not found")
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// taskScopeAudit returns the audited history of scope mutations for a task: who
// added or removed what, from which source, and why. The trigger that writes it
// was added after a worker auto-scoped two foreign hosts and nothing recorded it.
func (s *Server) taskScopeAudit(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store is not enabled")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	limit := atoiDefault(r.URL.Query().Get("limit"), 200)
	rows, err := as.ListTaskScopeAudit(taskID, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"audit": rows})
}

func (s *Server) frontier(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, []any{})
		return
	}
	fr, _ := t.Store.Frontier(atoiDefault(r.URL.Query().Get("limit"), 100))
	writeJSON(w, 200, taskNodeDTOs(fr))
}

func (s *Server) findings(w http.ResponseWriter, r *http.Request) {
	// No task parameter → the global "Findings" page: read from the standalone findings table (a finding survives task deletion).
	// With a task parameter → that task only (used by the task overview/findings tab), read from exploration_nodes (the nodes live as long as the task does).
	q := r.URL.Query()
	taskParam := q.Get("task")
	if taskParam == "" {
		// With page/limit → server-side pagination {items,total,...}; without → a bare array (used by the dashboard summary,
		// consistent with the intents endpoint). Filtering/sorting are always pushed down to SQL.
		if q.Get("page") == "" && q.Get("limit") == "" {
			fs, _ := s.m.pg.ListFindings(500)
			assets := s.resolveFindingAssets(fs)
			out := make([]FindingDTO, 0, len(fs))
			for _, f := range fs {
				dto := findingFromDB(f, assets)
				s.enrichFindingHardening(r.Context(), &dto, f.ID)
				out = append(out, dto)
			}
			writeJSON(w, 200, out)
			return
		}
		page := findingPaginationParam(q.Get("page"), 1, 0)
		limit := findingPaginationParam(q.Get("limit"), 20, 200)
		fs, total, err := s.m.pg.ListFindingsPage(findingFilterFromQuery(q), page, limit)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		assets := s.resolveFindingAssets(fs)
		out := make([]FindingDTO, 0, len(fs))
		for _, f := range fs {
			dto := findingFromDB(f, assets)
			s.enrichFindingHardening(r.Context(), &dto, f.ID)
			out = append(out, dto)
		}
		writeJSON(w, 200, map[string]any{"items": out, "total": total, "page": page, "page_size": limit})
		return
	}
	t := s.m.ResolveTask(taskParam)
	if t == nil {
		writeJSON(w, 200, []any{})
		return
	}
	f, err := t.Store.ListByKind(db.KindFinding, 200)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	tid, _ := strconv.ParseInt(t.ID, 10, 64)
	meta, err := s.m.pg.FindingMetaByNodeID(tid)
	if err != nil {
		log.Printf("[findings] task=%s meta: %v", t.ID, err)
	}
	var aidSet []int64
	for _, m := range meta {
		aidSet = append(aidSet, m.AssetIDs...)
	}
	assets := s.resolveAssetIDs(aidSet)
	out := findingDTOsForTask(t, f, meta, assets)

	// Related-task findings are a live, read-only view. Provenance metadata lets
	// the task UI suppress mutation affordances while retaining stable ids.
	sources, err := t.Store.DirectSourceStores()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for _, source := range sources {
		nodes, listErr := source.Store.ListByKind(db.KindFinding, 200)
		if listErr != nil {
			writeErr(w, 500, listErr.Error())
			return
		}
		for _, node := range nodes {
			node.SourceTaskID = source.Task.TaskID
			node.Inherited = true
		}
		sourceMeta, metaErr := s.m.pg.FindingMetaByNodeID(source.Task.TaskID)
		if metaErr != nil {
			log.Printf("[findings] source_task=%d meta: %v", source.Task.TaskID, metaErr)
		}
		var sourceAssetIDs []int64
		for _, item := range sourceMeta {
			sourceAssetIDs = append(sourceAssetIDs, item.AssetIDs...)
		}
		out = append(out, findingDTOsForOwner(
			i64s(source.Task.TaskID),
			source.Task.Description,
			nodes,
			sourceMeta,
			s.resolveAssetIDs(sourceAssetIDs),
		)...)
	}
	writeJSON(w, 200, out)
}

// normFilter maps the frontend's "all" sentinel (and empty) to "" so the DB layer
// treats it as no filter.
func normFilter(v string) string {
	if v == "all" {
		return ""
	}
	return v
}

// resolveFindingAssets loads every asset anchored by the given findings, keyed by
// id, so each finding DTO can render its assets' labels.
func (s *Server) resolveFindingAssets(fs []*db.DBFinding) map[int64]*db.Asset {
	var ids []int64
	for _, f := range fs {
		ids = append(ids, f.AssetIDs...)
	}
	return s.resolveAssetIDs(ids)
}

// resolveAssetIDs de-dupes ids and loads their asset rows into an id→asset map.
func (s *Server) resolveAssetIDs(ids []int64) map[int64]*db.Asset {
	assets := map[int64]*db.Asset{}
	seen := map[int64]bool{}
	var uniq []int64
	for _, id := range ids {
		if id > 0 && !seen[id] {
			seen[id] = true
			uniq = append(uniq, id)
		}
	}
	if len(uniq) == 0 {
		return assets
	}
	list, err := s.m.pg.Assets().GetByIDs(uniq)
	if err != nil {
		log.Printf("[findings] resolve assets: %v", err)
	}
	for _, a := range list {
		assets[a.ID] = a
	}
	return assets
}

// findingStats serves the whole-table aggregates (stat cards + vuln-class filter)
// for the paginated findings page.
func (s *Server) findingStats(w http.ResponseWriter, r *http.Request) {
	st, err := s.m.pg.FindingStats()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, st)
}

// getFinding returns one finding by its standalone-table id (DTO finding_id),
// with anchored assets resolved for display.
func (s *Server) getFinding(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	assets := s.resolveAssetIDs(f.AssetIDs)
	dto := findingFromDB(f, assets)
	s.enrichFindingHardening(r.Context(), &dto, f.ID)
	if contextTaskID := strings.TrimSpace(r.URL.Query().Get("context_task")); contextTaskID != "" {
		contextTask := s.m.ResolveTask(contextTaskID)
		if contextTask == nil {
			writeErr(w, 404, "context task not found")
			return
		}
		sourceTaskID, inherited, allowed := findingProvenanceInTask(contextTask, f.TaskID)
		if !allowed {
			writeErr(w, 404, "finding not available in task context")
			return
		}
		dto.SourceTaskID = sourceTaskID
		dto.Inherited = inherited
	}
	writeJSON(w, 200, dto)
}

// getFindingEvents returns a finding's audit trail (report, verification, triage, operator
// status changes). It is what lets the UI answer "who quarantined this, when and why" from
// recorded events instead of only the current badge.
func (s *Server) getFindingEvents(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	events, err := s.m.pg.FindingEvents(id, 200)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"events": events})
}

// findingsExport exports findings from the findings page.
//
//	scope   = filtered (reuse the page filters) | all (everything) | selected (the checked ids)
//	format  = md-single (one combined .md) | md-zip (one .md per vulnerability, zipped)
//	          | csv | json
//	ids     = comma-separated finding ids (required when scope=selected)
//	Filter params severity/status/vulnclass/task_id/q/sort match the list endpoint (used when scope=filtered).
func (s *Server) findingsExport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	scope := q.Get("scope")
	format := q.Get("format")

	var ids []int64
	var filter db.FindingFilter
	switch scope {
	case "selected":
		for _, part := range strings.Split(q.Get("ids"), ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			id, err := strconv.ParseInt(part, 10, 64)
			if err != nil || id <= 0 {
				writeErr(w, 400, "bad finding id: "+part)
				return
			}
			ids = append(ids, id)
		}
		if len(ids) == 0 {
			writeErr(w, 400, "no findings selected")
			return
		}
	case "all":
		// An empty filter adds no conditions.
	case "filtered", "":
		filter = findingFilterFromQuery(q)
	default:
		writeErr(w, 400, "bad scope: "+scope)
		return
	}

	fs, err := s.m.pg.ListFindingsForExport(filter, ids)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	stage, err := os.MkdirTemp("", "obsidra-finding-export-")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer os.RemoveAll(stage)
	if err = s.evidenceStore().StageFindingsExport(r.Context(), fs, stage, format == "md-zip"); err != nil {
		evidenceError(w, err)
		return
	}
	now := time.Now()
	stamp := now.Format("20060102-150405")
	setDownload := func(contentType, filename string) {
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	}

	switch format {
	case "md-single":
		setDownload("text/markdown; charset=utf-8", "findings-"+stamp+".md")
		_, _ = w.Write([]byte(report.FindingsMarkdown(fs, now)))
	case "md-zip":
		path := filepath.Join(stage, "findings.zip")
		if err := buildFindingsEvidenceZip(path, fs, stage, now); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		file, err := os.Open(path)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		defer file.Close()
		setDownload("application/zip", "findings-"+stamp+".zip")
		http.ServeContent(w, r, "findings.zip", now, file)
	case "csv":
		setDownload("text/csv; charset=utf-8", "findings-"+stamp+".csv")
		_, _ = w.Write(report.FindingsCSV(fs))
	case "json":
		assets := s.resolveFindingAssets(fs)
		out := make([]FindingDTO, 0, len(fs))
		for _, f := range fs {
			for i := range f.TrafficBindings {
				f.TrafficBindings[i].Snapshot.ReqHead = ""
				f.TrafficBindings[i].Snapshot.RespHead = ""
			}
			dto := findingFromDB(f, assets)
			s.enrichFindingHardening(r.Context(), &dto, f.ID)
			out = append(out, dto)
		}
		setDownload("application/json; charset=utf-8", "findings-"+stamp+".json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
	default:
		writeErr(w, 400, "bad format: "+format)
	}
}

func findingProvenanceInTask(contextTask *Task, findingTaskID *int64) (sourceTaskID string, inherited, allowed bool) {
	if contextTask == nil || findingTaskID == nil {
		return "", false, false
	}
	contextID, err := strconv.ParseInt(contextTask.ID, 10, 64)
	if err != nil {
		return "", false, false
	}
	if *findingTaskID == contextID {
		return "", false, true
	}
	for _, sourceID := range contextTask.lifecycleSnapshot().SourceTaskIDs {
		if sourceID == *findingTaskID {
			return i64s(sourceID), true, true
		}
	}
	return "", false, false
}

// findingLineage returns the exploration sub-DAG from the task root to this
// finding's node — the finding node + all its ancestors + edges among them — so
// the detail page can show "how this finding was reached". Empty {nodes,edges}
// when the finding has no node/task (e.g. the originating task was deleted).
func (s *Server) findingLineage(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	empty := map[string]any{"nodes": []any{}, "edges": []any{}}
	if f.NodeID == nil || f.TaskID == nil {
		writeJSON(w, 200, empty)
		return
	}
	t := s.m.ResolveTask(i64s(*f.TaskID))
	if t == nil {
		writeJSON(w, 200, empty)
		return
	}
	nodes, edges, err := t.Store.FindingLineage(*f.NodeID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"nodes": taskNodeDTOs(nodes), "edges": edgeDTOs(edges)})
}

// patchFinding partially updates a finding: any subset of {status, severity}.
// The id is the standalone findings-table id (DTO finding_id). Severity edits are
// mirrored onto the originating exploration node so the per-task view stays in
// sync. Returns the updated finding DTO.
func (s *Server) patchFinding(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	var body struct {
		Status    *string `json:"status"`
		Severity  *string `json:"severity"`
		Name      *string `json:"name"`
		VulnClass *string `json:"vulnclass"`
		// Optional operator rationale for a status change. A quarantine set from the UI used to
		// leave no record at all (no reason, no event, no actor): the badge changed and nobody
		// could say who did it or why.
		Reason *string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if body.Status == nil && body.Severity == nil && body.Name == nil && body.VulnClass == nil {
		writeErr(w, 400, "nothing to update: provide status/severity/name/vulnclass")
		return
	}
	if body.Status != nil {
		if !db.ValidFindingStatus(*body.Status) {
			writeErr(w, 400, "bad status: "+*body.Status)
			return
		}
		// Use the notifying variant: the status update and the "status changed push event" land in the same transaction,
		// avoiding a window where the status is changed but the push event is lost. A failed event registration does not affect the status update,
		// so only log it and do not return an error to the caller.
		from, found, notified, err := s.m.pg.SetFindingStatusWithNotify(r.Context(), id, *body.Status)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if !found {
			writeErr(w, 404, "finding not found")
			return
		}
		if !notified && from != *body.Status {
			log.Printf("[notify] status change event not registered finding=%d %s→%s (status already updated)", id, from, *body.Status)
		}
		if from != *body.Status {
			note := "status set from the web UI"
			if body.Reason != nil && strings.TrimSpace(*body.Reason) != "" {
				note = strings.TrimSpace(*body.Reason)
			}
			_ = s.m.pg.AppendFindingEvent(db.FindingEvent{
				FindingID: id, Kind: "status_change", Actor: "api",
				FromStatus: from, ToStatus: *body.Status, Note: note,
			})
			if body.Reason != nil && strings.TrimSpace(*body.Reason) != "" {
				if err := s.m.pg.SetFindingAcceptanceReason(id, strings.TrimSpace(*body.Reason)); err != nil {
					log.Printf("[findings] operator reason not stored finding=%d: %v", id, err)
				}
			}
		}
	}
	if body.Severity != nil {
		if !db.ValidSeverity(*body.Severity) {
			writeErr(w, 400, "bad severity: "+*body.Severity)
			return
		}
		n, err := s.m.pg.SetFindingSeverity(id, *body.Severity)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if n == 0 {
			writeErr(w, 404, "finding not found")
			return
		}
	}
	if body.Name != nil {
		n, err := s.m.pg.SetFindingName(id, strings.TrimSpace(*body.Name))
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if n == 0 {
			writeErr(w, 404, "finding not found")
			return
		}
	}
	if body.VulnClass != nil {
		n, err := s.m.pg.SetFindingVulnClass(id, strings.TrimSpace(*body.VulnClass))
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if n == 0 {
			writeErr(w, 404, "finding not found")
			return
		}
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	dto := findingFromDB(f, s.resolveAssetIDs(f.AssetIDs))
	s.enrichFindingHardening(r.Context(), &dto, f.ID)
	writeJSON(w, 200, dto)
}

// deleteFinding removes a finding (findings row + originating exploration node).
// id is the standalone findings-table id (DTO finding_id).
func (s *Server) deleteFinding(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	n, err := s.m.pg.DeleteFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if n == 0 {
		writeErr(w, 404, "finding not found")
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": true, "id": id})
}

func (s *Server) intents(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		// Back-compat: bare list shape when the task can't be resolved.
		writeJSON(w, 200, []any{})
		return
	}
	q := r.URL.Query()
	limit := min(atoiDefault(q.Get("limit"), 300), 500)
	// No paging params → preserve the legacy bare-array response so existing callers
	// (and the poll) keep working unchanged.
	if q.Get("before") == "" && q.Get("page") == "" {
		in, err := t.Store.ListByKind(db.KindIntent, limit)
		if err != nil {
			log.Printf("[intents] task=%s limit=%d: %v", t.ID, limit, err)
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, taskNodeDTOs(in))
		return
	}
	// Paged form: ?before=<id> (or ?page as a marker) → {items, has_more} so the
	// worker session list can reach past the old fixed 300 boundary on scroll. It
	// also includes immutable intent results from directly related tasks; those
	// rows never participate in this task's frontier or claim path.
	before := int64(atoiDefault(q.Get("before"), 0))
	in, hasMore, err := taskIntentHistoryPage(t.Store, before, limit, false, 0)
	if err != nil {
		log.Printf("[intents] task=%s before=%d limit=%d: %v", t.ID, before, limit, err)
		writeErr(w, 500, err.Error())
		return
	}
	sources, err := t.Store.DirectSourceStores()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for _, source := range sources {
		items, sourceMore, sourceErr := taskIntentHistoryPage(source.Store, before, limit, true, source.Task.TaskID)
		if sourceErr != nil {
			writeErr(w, 500, sourceErr.Error())
			return
		}
		in = append(in, items...)
		hasMore = hasMore || sourceMore
	}
	sort.Slice(in, func(i, j int) bool { return in[i].ID > in[j].ID })
	if len(in) > limit {
		in = in[:limit]
		hasMore = true
	}
	writeJSON(w, 200, map[string]any{"items": taskNodeDTOs(in), "has_more": hasMore})
}

func inheritedIntentResult(state string) bool {
	switch state {
	case "done", "blocked", "exhausted", "stopped":
		return true
	default:
		return false
	}
}

// inheritedGraphSnapshot exposes immutable source-task history without leaking
// work that is still open or running. Edges are filtered with the nodes so the
// response cannot contain dangling ids that reveal hidden live intent topology.
func inheritedGraphSnapshot(nodes []*db.Node, edges []db.Edge, sourceTaskID int64) ([]*db.Node, []db.Edge) {
	visible := make(map[int64]struct{}, len(nodes))
	filteredNodes := make([]*db.Node, 0, len(nodes))
	for _, node := range nodes {
		if node == nil || (node.Kind == db.KindIntent && !inheritedIntentResult(node.State)) {
			continue
		}
		node.SourceTaskID = sourceTaskID
		node.Inherited = true
		visible[node.ID] = struct{}{}
		filteredNodes = append(filteredNodes, node)
	}
	filteredEdges := make([]db.Edge, 0, len(edges))
	for _, edge := range edges {
		if _, ok := visible[edge.From]; !ok {
			continue
		}
		if _, ok := visible[edge.To]; !ok {
			continue
		}
		filteredEdges = append(filteredEdges, edge)
	}
	return filteredNodes, filteredEdges
}

// taskIntentHistoryPage returns one newest-first page for an exploration.
// A source may have many open/running intents, so keep paging until enough
// historical results are collected instead of leaking its frontier into the UI.
func taskIntentHistoryPage(store *db.ExplorationStore, before int64, limit int, inherited bool, sourceTaskID int64) ([]*db.Node, bool, error) {
	if !inherited {
		return store.ListByKindPage(db.KindIntent, before, limit)
	}
	batch := max(limit, 300)
	cursor := before
	out := make([]*db.Node, 0, limit+1)
	for {
		page, more, err := store.ListByKindPage(db.KindIntent, cursor, batch)
		if err != nil {
			return nil, false, err
		}
		for _, node := range page {
			if !inheritedIntentResult(node.State) {
				continue
			}
			node.SourceTaskID = sourceTaskID
			node.Inherited = true
			out = append(out, node)
			if len(out) > limit {
				return out[:limit], true, nil
			}
		}
		if !more || len(page) == 0 {
			return out, false, nil
		}
		cursor = page[len(page)-1].ID
	}
}

// explorationGraph returns the whole exploration chain (task graph) as nodes+edges.
func (s *Server) explorationGraph(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, map[string]any{"nodes": []any{}, "edges": []any{}})
		return
	}
	nodes, err := t.Store.Nodes(2000)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	edges, err := t.Store.Edges(5000)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	sources, err := t.Store.DirectSourceStores()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for _, source := range sources {
		sourceNodes, nodeErr := source.Store.Nodes(2000)
		if nodeErr != nil {
			writeErr(w, 500, nodeErr.Error())
			return
		}
		sourceEdges, edgeErr := source.Store.Edges(5000)
		if edgeErr != nil {
			writeErr(w, 500, edgeErr.Error())
			return
		}
		sourceNodes, sourceEdges = inheritedGraphSnapshot(sourceNodes, sourceEdges, source.Task.TaskID)
		nodes = append(nodes, sourceNodes...)
		edges = append(edges, sourceEdges...)
	}
	writeJSON(w, 200, map[string]any{"nodes": taskNodeDTOs(nodes), "edges": edgeDTOs(edges)})
}

// explorationNodes serves the announcement board: this task's own exploration nodes as a
// paged time series (newest first unless ?order=asc), filterable by kind/state
// and a payload substring. Inherited nodes are deliberately out of scope — the
// board reports what this task is doing right now, and paging across the source
// tasks' stores would make the cursor meaningless.
// Response also carries the edges touching the page plus the neighbour nodes
// they point at, so each row can state where it came from and what it produced.
func (s *Server) explorationNodes(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page := atoiDefault(q.Get("page"), 1)
	size := atoiDefault(q.Get("size"), 20)
	t := s.m.ResolveTask(q.Get("task"))
	if t == nil {
		writeJSON(w, 200, map[string]any{
			"items": []any{}, "total": 0, "page": page, "size": size,
			"edges": []any{}, "refs": map[string]any{},
		})
		return
	}
	filter := db.NodeFilter{
		Kinds:  csvValues(q.Get("kind")),
		States: csvValues(q.Get("state")),
		Query:  q.Get("q"),
		Asc:    q.Get("order") == "asc",
	}
	nodes, total, err := t.Store.NodesPage(filter, page, size)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	ids := make([]int64, 0, len(nodes))
	onPage := make(map[int64]bool, len(nodes))
	for _, n := range nodes {
		ids = append(ids, n.ID)
		onPage[n.ID] = true
	}
	edges, err := t.Store.EdgesTouching(ids)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	neighbourSet := map[int64]bool{}
	for _, e := range edges {
		if !onPage[e.From] {
			neighbourSet[e.From] = true
		}
		if !onPage[e.To] {
			neighbourSet[e.To] = true
		}
	}
	neighbourIDs := make([]int64, 0, len(neighbourSet))
	for id := range neighbourSet {
		neighbourIDs = append(neighbourIDs, id)
	}
	neighbours, err := t.Store.NodesByIDs(neighbourIDs)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	refs := make(map[string]TaskNodeDTO, len(neighbours))
	for _, n := range neighbours {
		refs[i64s(n.ID)] = taskNodeDTO(n)
	}
	writeJSON(w, 200, map[string]any{
		"items":  taskNodeDTOs(nodes),
		"total":  total,
		"page":   page,
		"size":   size,
		"edges":  edgeDTOs(edges),
		"refs":   refs,
		"assets": s.nodeAnchoredAssets(t, append(ids, neighbourIDs...)),
	})
}

// nodeAnchoredAssets resolves the exploration_anchors of the given nodes into
// display-ready asset labels, keyed by node id. Anchors are provenance decoration
// for the announcement board — a failure here must not cost the caller its page, so errors are
// logged and degrade to "no assets".
func (s *Server) nodeAnchoredAssets(t *Task, nodeIDs []int64) map[string][]FindingAssetDTO {
	out := map[string][]FindingAssetDTO{}
	anchors, err := t.Store.NodeAssets(nodeIDs)
	if err != nil {
		log.Printf("[broadcast] node assets: %v", err)
		return out
	}
	var flat []int64
	for _, ids := range anchors {
		flat = append(flat, ids...)
	}
	assets := s.resolveAssetIDs(flat)
	for nodeID, ids := range anchors {
		if dtos := findingAssetDTOs(ids, assets); len(dtos) > 0 {
			out[i64s(nodeID)] = dtos
		}
	}
	return out
}

// csvValues splits a comma-separated query parameter, dropping empty entries.
func csvValues(s string) []string {
	out := []string{}
	for _, part := range strings.Split(s, ",") {
		if v := strings.TrimSpace(part); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// activity returns the worker execution step log (incremental via ?since=seq).
func (s *Server) activity(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, map[string]any{"items": []any{}, "cursor": 0})
		return
	}
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	limit := atoiDefault(r.URL.Query().Get("limit"), 300)
	var intentPtr *int64
	if iv := r.URL.Query().Get("intent"); iv != "" {
		if n, err := strconv.ParseInt(iv, 10, 64); err == nil {
			intentPtr = &n
		}
	}
	var (
		items  []db.Activity
		cursor int64
		err    error
	)
	if intentPtr != nil {
		items, cursor, err = t.Store.ActivityListWithSources(*intentPtr, since, limit)
	} else {
		items, cursor, err = t.Store.ActivityList(nil, since, limit)
	}
	if err != nil {
		log.Printf("[activity] task=%s since=%d limit=%d intent=%v: %v", t.ID, since, limit, intentPtr, err)
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"items": activityDTOs(items), "cursor": cursor})
}

// parseActivitySession maps a stable session key (main | plan | intent:<ID>) to a
// DB session filter. Goal Agent + Planner both live under worker="planner" (the
// single Plan session); a Worker session is one intent, keyed by its node id.
func parseActivitySession(sess string) (db.ActivitySessionFilter, bool) {
	switch {
	case sess == "" || sess == "main":
		// bare "main" = the current segment; caller resolves MainSeg via the store.
		return db.ActivitySessionFilter{Main: true}, true
	case strings.HasPrefix(sess, "main:"):
		seg, err := strconv.Atoi(strings.TrimPrefix(sess, "main:"))
		if err != nil || seg < 0 {
			return db.ActivitySessionFilter{}, false
		}
		return db.ActivitySessionFilter{Main: true, MainSeg: &seg}, true
	case sess == "plan":
		return db.ActivitySessionFilter{Worker: "planner"}, true
	case strings.HasPrefix(sess, "intent:"):
		id, err := strconv.ParseInt(strings.TrimPrefix(sess, "intent:"), 10, 64)
		if err != nil {
			return db.ActivitySessionFilter{}, false
		}
		return db.ActivitySessionFilter{NodeID: &id}, true
	}
	return db.ActivitySessionFilter{}, false
}

// activitySessionStore resolves a worker session against the current task and
// its direct sources. Planner/main always stay local; inherited intent sessions
// are immutable history and use the source exploration only for reads.
func activitySessionStore(t *Task, filter db.ActivitySessionFilter) (*db.ExplorationStore, int64, error) {
	if filter.NodeID == nil {
		return t.Store, 0, nil
	}
	node, err := t.Store.GetNodeWithSources(*filter.NodeID)
	if err != nil {
		return nil, 0, err
	}
	if node == nil || node.Kind != db.KindIntent {
		return nil, 0, nil
	}
	if !node.Inherited {
		return t.Store, 0, nil
	}
	if !inheritedIntentResult(node.State) {
		return nil, 0, nil
	}
	sources, err := t.Store.DirectSourceStores()
	if err != nil {
		return nil, 0, err
	}
	for _, source := range sources {
		if source.Task.TaskID == node.SourceTaskID {
			return source.Store, source.Task.TaskID, nil
		}
	}
	return nil, 0, nil
}

// activityHistory serves one reverse-paginated page of a session's activity history.
// The latest page (no ?before) opens a session; ?before=<id> pulls the older page on
// scroll-up. snapshot_cursor is the TASK-level max id at query time — the client uses
// it to open the single task SSE at since=snapshot_cursor so history (id<=cursor) and
// the live tail (id>cursor) meet with no gap and no overlap.
func (s *Server) activityHistory(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	q := r.URL.Query()
	sess := q.Get("session")
	filter, ok := parseActivitySession(sess)
	if !ok {
		writeErr(w, 400, "bad session")
		return
	}
	if filter.Main && filter.MainSeg == nil { // bare "main" → the current segment
		seg, err := t.Store.CurrentMainSeg()
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		filter.MainSeg = &seg
	}
	before := int64(atoiDefault(q.Get("before"), 0))
	limit := min(atoiDefault(q.Get("limit"), 200), 500) // cap so one request can't pull an unbounded slice
	store, sourceTaskID, err := activitySessionStore(t, filter)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if store == nil {
		writeErr(w, 404, "session not found")
		return
	}
	// The browser tails only this task's broadcaster. Keep the SSE join cursor
	// local even when the opened worker transcript comes from a related task.
	snapshot, err := t.Store.ActivityMaxID()
	if err != nil {
		log.Printf("[activity/history] task=%s session=%s snapshot: %v", t.ID, sess, err)
		writeErr(w, 500, err.Error())
		return
	}
	var items []db.Activity
	var hasMore bool
	if sourceTaskID > 0 {
		// Source sessions are readable only while the intent remains terminal. The
		// DB query also removes model reasoning/accounting rows from inherited data.
		items, hasMore, err = store.ActivityPageForTerminalIntent(*filter.NodeID, before, limit)
	} else {
		items, hasMore, err = store.ActivityPage(filter, before, limit)
	}
	if err != nil {
		log.Printf("[activity/history] task=%s session=%s before=%d limit=%d: %v", t.ID, sess, before, limit, err)
		writeErr(w, 500, err.Error())
		return
	}
	if sourceTaskID > 0 {
		for i := range items {
			items[i].SourceTaskID = sourceTaskID
			items[i].Inherited = true
		}
	}
	earliest := before
	if len(items) > 0 {
		earliest = items[0].ID
	}
	writeJSON(w, 200, map[string]any{
		"items":           activityDTOs(items),
		"snapshot_cursor": snapshot,
		"earliest_cursor": earliest,
		"has_more":        hasMore,
	})
}

// tokenStats returns per-worker token usage (input/output/cache read/write) for a
// task — main agent, planner, and each work#N.
func (s *Server) tokenStats(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, map[string]any{
			"workers":  []db.TokenUsage{},
			"sessions": []db.SessionTokenUsage{},
			"total":    tokenTotalDTO(db.TokenUsage{}),
		})
		return
	}
	stats, err := t.Store.TokenStatsByWorker()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// Session and whole-task token totals come from the per-call llm_usage ledger,
	// NOT from the activity graph: activity keeps one usage object per run (its last
	// turn) on kind='result', which undercounts output by ~4x, while kind='usage' rows
	// carry cumulative session usage (which overcounts by ~11x). llm_usage is written
	// per HTTP call from provider-reported usage, so its sums match the same ledger the
	// cost figure already comes from.
	sessions, err := s.m.PG().SessionTokenUsageFromLedger(t.ID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	total, err := s.m.PG().TokenUsageFromLedger(t.ID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if total.InputTokens == 0 && total.OutputTokens == 0 {
		// Pre-ledger history (or a task with no metered calls yet): fall back to the
		// activity aggregate so older tasks keep showing what they have.
		if fallback, ferr := t.Store.TokenTotal(); ferr == nil {
			total = fallback
		}
	}
	// Spend belongs beside the token total: the sessions panel shows "Task totals"
	// and had tokens only.
	totalDTO := tokenTotalDTO(total)
	if cost, cerr := s.m.PG().TaskCostFor(t.ID); cerr == nil {
		totalDTO.CostUSD = cost.CostUSD
		totalDTO.UnpricedCalls = cost.UnpricedCalls
	}
	writeJSON(w, 200, map[string]any{"workers": stats, "sessions": sessions, "total": totalDTO})
}

// tokenDailyStats returns global token consumption aggregated by calendar day
// (UTC) across all tasks for the past ?days=N days (default 30).
func (s *Server) tokenDailyStats(w http.ResponseWriter, r *http.Request) {
	days := atoiDefault(r.URL.Query().Get("days"), 30)
	if s.m.pg == nil {
		writeJSON(w, 200, []any{})
		return
	}
	buckets, err := s.m.pg.TokenDailyAll(days)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if buckets == nil {
		buckets = []db.DailyTokenBucket{}
	}
	writeJSON(w, 200, buckets)
}

// conversationTokens returns per-conversation token summaries so the dashboard can
// merge chat (conversation) usage into its per-profile / daily token stats — which
// otherwise count only task (exploration) usage.
func (s *Server) conversationTokens(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeJSON(w, 200, []any{})
		return
	}
	rows, err := s.m.pg.ConversationTokenSummaries()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, rows)
}

// streamActivity is the live SSE tail: it replays history after ?since=<seq>, then
// pushes each newly appended activity for the task. The seq cursor makes history +
// live join gap-free; on reconnect the client passes its last seq to catch any
// dropped events. Optional ?intent=<id> scopes the stream to one worker session.
// getLogs returns recent backend log lines (Seq > since), newest-last.
func (s *Server) getLogs(w http.ResponseWriter, r *http.Request) {
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	limit := atoiDefault(r.URL.Query().Get("limit"), 500)
	lines, cursor := logSink.recent(since, limit)
	writeJSON(w, 200, map[string]any{"items": lines, "cursor": cursor})
}

// getLogsHistory returns older log lines from the DB (before a given db_id).
// GET /api/logs/history?before=<db_id>&limit=200
// Returns {items:[LogLine], has_more: bool}.
func (s *Server) getLogsHistory(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeJSON(w, 200, map[string]any{"items": []any{}, "has_more": false})
		return
	}
	before := int64(atoiDefault(r.URL.Query().Get("before"), 0))
	limit := atoiDefault(r.URL.Query().Get("limit"), 200)
	if limit > 500 {
		limit = 500
	}
	// If no before given, return the most recent DB rows (mirrors ring restore).
	var (
		rows []*db.DBLog
		err  error
	)
	if before <= 0 {
		rows, err = s.m.pg.RecentLogs(limit)
	} else {
		rows, err = s.m.pg.ListLogsBefore(before, limit)
	}
	if err != nil {
		writeErr(w, 500, "db: "+err.Error())
		return
	}
	items := make([]LogLine, 0, len(rows))
	for _, r := range rows {
		items = append(items, LogLine{
			DBID:  r.ID,
			TS:    r.CreatedAt.Format(time.RFC3339),
			Level: r.Level,
			Tag:   r.Tag,
			Text:  r.Text,
		})
	}
	writeJSON(w, 200, map[string]any{"items": items, "has_more": len(rows) == limit})
}

// streamLogs is the live SSE tail of the backend log: replays history after
// ?since=<seq>, then pushes each new line.
func (s *Server) streamLogs(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming unsupported")
		return
	}
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch, unsub := logSink.subscribe()
	defer unsub()
	// SV-9: send reports write failure so a disconnected client ends the
	// replay/live loops immediately instead of streaming into the void.
	send := func(l LogLine) bool {
		b, _ := json.Marshal(l)
		if _, err := fmt.Fprintf(w, "data: %s\n\n", b); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}
	lines, cursor := logSink.recent(since, 1000)
	for _, l := range lines {
		if r.Context().Err() != nil || !send(l) {
			return
		}
	}
	if cursor > since {
		since = cursor
	}
	flusher.Flush()

	ctx := r.Context()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case l, ok := <-ch:
			if !ok {
				return
			}
			if l.Seq <= since {
				continue
			}
			since = l.Seq
			if !send(l) {
				return
			}
		case <-ping.C:
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func (s *Server) streamActivity(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming unsupported")
		return
	}
	var intentPtr *int64
	if iv := r.URL.Query().Get("intent"); iv != "" {
		if n, err := strconv.ParseInt(iv, 10, 64); err == nil {
			intentPtr = &n
		}
	}
	// Cursor precedence: the browser's automatic reconnect sends Last-Event-ID (the
	// last id it received) — trust it over the query so an auto-reconnect resumes
	// exactly where it dropped. A fresh/manual connect has no header and passes
	// since=<snapshot_cursor> from the history page instead.
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	if le := r.Header.Get("Last-Event-ID"); le != "" {
		if n, err := strconv.ParseInt(le, 10, 64); err == nil {
			since = n
		}
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no") // disable proxy buffering

	// Subscribe BEFORE replaying history so events in between aren't lost; dedup the
	// overlap by skipping channel events whose id was already replayed.
	ch, unsub := s.engine.Broadcaster().Subscribe(t.ID)
	defer unsub()

	// Write an initial SSE comment immediately so browsers (especially Firefox/Gecko)
	// receive the first body chunk and fire EventSource.onopen right away instead of
	// staying in CONNECTING ("Reconnecting") until the 20s ping ticker fires.
	if _, err := fmt.Fprint(w, ": connected\n\n"); err != nil {
		return
	}
	flusher.Flush()

	// Emit a standard SSE id: line so the browser echoes it as Last-Event-ID on
	// auto-reconnect (see cursor precedence above).
	// SV-9: sendSSE reports failure; both loops stop on a dead client.
	sendSSE := func(a db.Activity) bool {
		b, _ := json.Marshal(activityDTO(a))
		if _, err := fmt.Fprintf(w, "id: %d\ndata: %s\n\n", a.ID, b); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}

	// Compensate the DB backlog after `since` in batches until caught up. This is the
	// gap between the history snapshot and the live tail — NOT the first-page history
	// (that's the /activity/history endpoint). A long task can have far more than one
	// batch, so loop instead of a single fixed read; on a query error log it and close
	// so the client reconnects and retries from its last id (broadcast is lossy — the
	// DB is the source of truth). The Broadcaster keeps buffering live events meanwhile;
	// the id<=since skip below drops any that this replay already covered.
	const replayBatch = 500
	for {
		// SV-9: a client that disconnected during a long replay must end
		// the loop (and the DB polling) instead of running to catch-up.
		if r.Context().Err() != nil {
			return
		}
		items, cursor, err := t.Store.ActivityList(intentPtr, since, replayBatch)
		if err != nil {
			log.Printf("[activity/stream] task=%s replay since=%d: %v", t.ID, since, err)
			return
		}
		for _, a := range items {
			if r.Context().Err() != nil || !sendSSE(a) {
				return
			}
		}
		if cursor > since {
			since = cursor
		}
		if len(items) < replayBatch {
			break
		}
	}
	flusher.Flush()

	ctx := r.Context()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case a, ok := <-ch:
			if !ok {
				return
			}
			if a.Kind == resyncActivityKind {
				// SV-9: the broadcaster dropped events for this slow
				// subscriber. Tell the client to refetch from its last
				// seq instead of leaving a silent gap in the stream.
				if _, err := fmt.Fprintf(w, "event: resync\ndata: {\"since\":%d}\n\n", since); err != nil {
					return
				}
				flusher.Flush()
				continue
			}
			if a.ID <= since {
				continue // already replayed
			}
			if intentPtr != nil && (a.NodeID == nil || *a.NodeID != *intentPtr) {
				continue // scoped session: only this intent's steps
			}
			since = a.ID
			if !sendSSE(a) {
				return
			}
		case <-ping.C:
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

// activityDetail lazily returns the full detail blob for one step.
func (s *Server) activityDetail(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no task")
		return
	}
	seq, _ := strconv.ParseInt(r.PathValue("seq"), 10, 64)
	d, err := taskActivityDetail(t, seq)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"detail": d})
}

// taskActivityDetail keeps the legacy local-task behavior (including thinking
// rows), while inherited details are restricted to terminal worker intents.
// This prevents a guessed global activity id from exposing source planner/main
// or in-flight transcripts.
func taskActivityDetail(t *Task, seq int64) (string, error) {
	return t.Store.ActivityDetailWithSources(seq)
}

func (s *Server) getTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeJSON(w, 200, map[string]any{"enabled": false, "exchanges": []any{}})
		return
	}
	q := r.URL.Query()
	page := atoiDefault(q.Get("page"), 0)
	size := atoiDefault(q.Get("size"), 100)
	ex, matched, _ := tr.Page(traffic.PageQuery{
		Host:    q.Get("host"),
		Method:  q.Get("method"),
		Query:   q.Get("q"),
		Body:    q.Get("body"),
		Path:    q.Get("path"),
		Status:  q.Get("status"),
		RespMin: int64(atoiDefault(q.Get("resp_min"), -1)),
		RespMax: int64(atoiDefault(q.Get("resp_max"), -1)),
		Sort:    q.Get("sort"),
		Order:   q.Get("order"),
	}, page, size)
	count, _ := tr.Count() // global total, for the stat card
	writeJSON(w, 200, map[string]any{
		"enabled":   s.m.TrafficEnabled(), // reflect the capture toggle
		"proxy":     s.m.ProxyAddr(),
		"count":     count,   // total recorded (unfiltered)
		"total":     matched, // rows matching the current filter (for pagination)
		"page":      page,
		"size":      size,
		"exchanges": trafficDTOs(ex),
	})
}

// getTrafficHosts returns distinct recorded hosts with counts, for the page's
// target picker (pick a host → filter the list, then delete it).
func (s *Server) getTrafficHosts(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeJSON(w, 200, map[string]any{"hosts": []any{}})
		return
	}
	hosts, err := tr.Hosts()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"hosts": hosts})
}

// deleteTraffic removes recorded traffic for every host containing the query's
// host substring (the page's host filter is substring-based, so what you
// filtered is what gets deleted): index rows + each host's file tree, then
// garbage-collects blobs no remaining exchange references. Empty host → 400.
// Returns the number of exchanges deleted.
func (s *Server) deleteTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	host := strings.TrimSpace(r.URL.Query().Get("host"))
	if host == "" {
		writeErr(w, 400, "missing host")
		return
	}
	n, err := tr.DeleteHost(host)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": n})
}

// deleteTrafficHosts removes traffic for a set of EXACT hosts (JSON body
// {"hosts": [...]}) — the batch path for the page's multi-select delete. Exact
// match, so picking "api.example.com" never sweeps "api.example.com.cn".
// Returns the number of exchanges deleted.
func (s *Server) deleteTrafficHosts(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	var req struct {
		Hosts []string `json:"hosts"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	hosts := make([]string, 0, len(req.Hosts))
	for _, h := range req.Hosts {
		if h = strings.TrimSpace(h); h != "" {
			hosts = append(hosts, h)
		}
	}
	if len(hosts) == 0 {
		writeErr(w, 400, "missing hosts")
		return
	}
	n, err := tr.DeleteHostsExact(hosts)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": n})
}

// deleteAllTraffic purges every recorded exchange, then compacts the index so
// the space is actually returned to the filesystem — an emptied index is the one
// moment a full rewrite is cheap. Evidence already bound to a finding lives in
// the evidence store and is deliberately left alone. Returns the number of
// exchanges deleted and the bytes of index reclaimed.
func (s *Server) deleteAllTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	n, reclaimed, err := tr.DeleteAll()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": n, "reclaimed": reclaimed})
}

// getTrafficExchange returns the full raw request/response of one exchange,
// read on demand from the traffic tree (bodies are not in the paged list).
func (s *Server) getTrafficExchange(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	id := r.URL.Query().Get("id")
	if id == "" {
		writeErr(w, 400, "missing id")
		return
	}
	req, resp, err := tr.Get(id)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"req": req, "resp": resp})
}

// getTrafficBlob streams one oversized body by its sha256. Bodies past the inline
// threshold are not carried by the exchange endpoint — it returns a preview plus
// an "@blob sha256:<hash>" pointer — so this is how the UI fetches them whole.
// Streamed rather than buffered: these are the bodies too large to hold in memory.
func (s *Server) getTrafficBlob(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	hash := strings.TrimSpace(r.URL.Query().Get("hash"))
	if hash == "" {
		writeErr(w, 400, "missing hash")
		return
	}
	f, size, err := tr.Blob(hash)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", hash+".bin"))
	if _, err := io.Copy(w, f); err != nil {
		log.Printf("[traffic] downloading blob %s interrupted: %v", hash, err)
	}
}

// getSettings returns the runtime app settings the UI toggles. The Brave API key
// is returned as a boolean presence flag (brave_key_set), never the value itself,
// so the UI can show "configured" without echoing the secret back.
func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.settingsPayload())
}

func (s *Server) settingsPayload() map[string]any {
	on, backend, braveKey, tavilyKey, proxy := s.m.WebSearch()
	pyStored, _, _ := s.m.pg.GetSetting(settingPythonInterp)
	concOn, concLimit := s.m.ConcurrencyLimit()
	if concLimit == 0 {
		concLimit = defaultConcurrencyLimit // echo a sensible default to the UI even when disabled
	}
	return map[string]any{
		"traffic_capture":       s.m.TrafficEnabled(),
		"agent_traffic_binding": s.m.pg.GetBool(settingAgentTrafficBinding, true),
		"llm_record":            s.m.LLMRecordEnabled(),
		"account_auto_approve":  s.m.pg.GetBool(settingAccountAutoApprove, false),
		"browser_auto_approve":  s.m.pg.GetBool(settingBrowserAutoApprove, false),
		"web_search_enabled":    on,
		"web_search_backend":    backend,
		"brave_key_set":         strings.TrimSpace(braveKey) != "",
		"tavily_key_set":        strings.TrimSpace(tavilyKey) != "",
		// External recon/intel provider keys consumed by the service_intel host tool.
		// Values are write-only; the UI/API only learns whether a provider is configured.
		"shodan_keys_set":        reconKeySet(s.m.pg, settingShodanAPIKeys),
		"virustotal_keys_set":    reconKeySet(s.m.pg, settingVirusTotalAPIKeys),
		"securitytrails_key_set": reconKeySet(s.m.pg, settingSecTrailsKey),
		"urlscan_key_set":        reconKeySet(s.m.pg, settingURLScanKey),
		"leakix_key_set":         reconKeySet(s.m.pg, settingLeakIXAPIKey),
		"netlas_key_set":         reconKeySet(s.m.pg, settingNetlasAPIKey),
		"fofa_key_set":           reconKeySet(s.m.pg, settingFOFAAPIKey),
		"web_search_proxy":       proxy,                       // dedicated egress proxy (http/https/socks5), empty = direct
		"global_proxy":           s.m.GlobalProxy(),           // global egress proxy (http/https/socks5), all target traffic goes through it, empty = direct
		"python_interpreter":     strings.TrimSpace(pyStored), // user/auto-set value (empty = detect at runtime)
		"workers":                s.m.Workers(),               // number of concurrent worker agents (default 3); applies to tasks started afterwards
		// Minimum honest severity accepted without an escalation hypothesis (medium|low|info; default medium). Access-control classes (IDOR/BOLA/BFLA/authz) sit one step below it.
		"submission_floor_min_severity": s.submissionFloorMinSeverity(),
		"task_concurrency_enabled":      concOn,    // task concurrency cap switch (off by default)
		"task_concurrency_limit":        concLimit, // max concurrently running tasks (defaults to 5 once enabled)
		// LLM round-robin (failover). Off by default; once enabled, agents using the global active profile
		// automatically switch to the next profile when the current one is unavailable. bind_fallback only matters while round-robin is on (off by default).
		"llm_pool_enabled":       s.m.LLMPoolEnabled(),
		"llm_pool_bind_fallback": s.m.LLMPoolBindFallback(),
		// Constraint injection scope (both on by default): splice this task's allow/deny constraints into the matching agent's system prompt.
		"constraints_inject_planner": s.constraintInjectPlanner(),
		"constraints_inject_worker":  s.constraintInjectWorker(),
		// Experimental: noa model-driven context compaction (off by default). Once enabled, the four agent types the platform wires in have their context compaction
		// taken over by noa instead of the built-in compaction; read once per run and applied to runs started afterwards.
		"noa_compaction": s.m.NoaCompactionEnabled(),
		// Global vulnerability IM push settings. Channels are a standalone resource managed via /api/notify/*;
		// only the three settings that apply to every channel live here.
		"notify_enabled":             s.m.pg.GetBool(settingNotifyEnabled, true),
		"notify_public_base_url":     notifyPublicBaseURL(s.m.pg),
		"notify_digest_interval_min": notifyDigestIntervalMin(s.m.pg),
		// Global browser flow lists (set once per deployment, never scope-promoted).
		// Reported so an operator can see what a redirect will be allowed to reach.
		"browser_flow_hosts":        browserFlowHostsSetting(s.m.pg),
		"browser_collaborator_host": browserCollaboratorHostSetting(s.m.pg),
		"egress_scope_mode":         egressScopeModeSettingValue(s.m.pg),
		"hackerone_username":        hackeroneUsernameSettingValue(s.m.pg),
		// Effective target noise profile (off by default): the stored setting, else OBSIDRA_EGRESS_PROFILE.
		"noise_profile": egress.CurrentProfile().Name,
	}
}

const settingHackerOneUsername = "hackerone_username"

func egressScopeModeSettingValue(pg *db.DB) string {
	if pg != nil {
		if raw, ok, err := pg.GetSetting(egressScopeModeSetting); err == nil && ok {
			if mode, err := normalizeEgressScopeMode(raw); err == nil {
				return mode
			}
		}
	}
	return "warn"
}

func normalizeEgressScopeMode(raw string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(raw))
	if mode == "" {
		return "warn", nil
	}
	if mode != "warn" && mode != "block" {
		return "", fmt.Errorf("egress_scope_mode must be warn or block")
	}
	return mode, nil
}

func hackeroneUsernameSettingValue(pg *db.DB) string {
	if pg == nil {
		return ""
	}
	raw, ok, err := pg.GetSetting(settingHackerOneUsername)
	if err != nil || !ok {
		return ""
	}
	return sanitizeHackeroneUsername(raw)
}

func normalizeHackerOneUsernameSetting(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	sanitized := sanitizeHackeroneUsername(trimmed)
	if sanitized == "" {
		return "", fmt.Errorf("hackerone_username must contain only letters, digits, '-' or '_'")
	}
	return sanitized, nil
}

// reconKeySet reports whether a service_intel provider key is configured, without
// ever returning the value: provider credentials are write-only through the API.
func reconKeySet(pg *db.DB, key string) bool {
	v, ok, err := pg.GetSetting(key)
	return err == nil && ok && strings.TrimSpace(v) != ""
}

// browserFlowHostsSetting renders the stored identity/SSO host list.
func browserFlowHostsSetting(pg *db.DB) string {
	raw, _, _ := pg.GetSetting(browserSettingFlowHosts)
	return strings.Join(parseBrowserHostList(raw), ",")
}

// browserCollaboratorHostSetting renders the stored OOB collaborator host.
func browserCollaboratorHostSetting(pg *db.DB) string {
	raw, _, _ := pg.GetSetting(browserSettingCollaboratorHost)
	return firstParsedHost(raw)
}

// notifyPublicBaseURL reads the external address used for push callback links.
func notifyPublicBaseURL(pg *db.DB) string {
	v, _, _ := pg.GetSetting(settingNotifyPublicBaseURL)
	return v
}

// notifyDigestIntervalMin reads the digest interval (minutes), falling back to the default when invalid or unset.
// Echo the default instead of an empty string so the UI can prefill the currently effective value.
func notifyDigestIntervalMin(pg *db.DB) int {
	v, ok, _ := pg.GetSetting(settingNotifyDigestMinutes)
	if !ok {
		return notifyDefaultDigestMinutes
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n <= 0 {
		return notifyDefaultDigestMinutes
	}
	return n
}

// pgDetectPython re-runs interpreter detection, stores + returns it.
func (s *Server) pgDetectPython(w http.ResponseWriter, r *http.Request) {
	p := detectPython()
	if p == "" {
		writeErr(w, 404, "no python detected (neither python3 nor python is on PATH)")
		return
	}
	if err := s.m.pg.SetSetting(settingPythonInterp, p); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"python_interpreter": p})
}

// putSettings applies a settings change. Toggling traffic_capture rebuilds the
// agents (applyLLM) so the new proxy/traffic-tools/prompt state takes hold — when
// off, agents get no proxy config, no traffic tools, and no proxy prompt content.
func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TrafficCapture      *bool `json:"traffic_capture"`
		AgentTrafficBinding *bool `json:"agent_traffic_binding"`
		LLMRecord           *bool `json:"llm_record"` // LLM recording switch (off by default); takes effect immediately, no agent rebuild needed
		// AccountAutoApprove drops the per-call approval prompt for test-account provisioning
		// (register/import/verify/email_check only; delete and credential reveal always ask).
		// Read per call, so switching it applies to calls already in flight.
		AccountAutoApprove *bool `json:"account_auto_approve"`
		// BrowserAutoApprove drops the per-call human approval prompt for sensitive
		// Playwright actions (browser_fill_form, browser_evaluate, browser_type, etc.)
		// on a held task lease. Read per call, so toggling applies immediately.
		BrowserAutoApprove *bool `json:"browser_auto_approve"`
		// Web search. WebSearchEnabled/Backend toggle the tool + backend; BraveKey/TavilyKey
		// are optional — omit (null) to leave a stored key untouched, send "" to clear.
		WebSearchEnabled *bool   `json:"web_search_enabled"`
		WebSearchBackend *string `json:"web_search_backend"`
		BraveKey         *string `json:"brave_search_api_key"`
		TavilyKey        *string `json:"tavily_search_api_key"`
		// External recon/intel provider keys for the service_intel host tool. Write-only:
		// null leaves the stored value alone, "" clears it. Shodan and VirusTotal accept
		// comma-separated key lists (the tool rotates past a rejected/quota-limited key);
		// FOFA takes "email:key".
		ShodanAPIKeys        *string `json:"shodan_api_keys"`
		VirusTotalAPIKeys    *string `json:"virustotal_api_keys"`
		SecurityTrailsAPIKey *string `json:"securitytrails_api_key"`
		URLScanAPIKey        *string `json:"urlscan_api_key"`
		LeakIXAPIKey         *string `json:"leakix_api_key"`
		NetlasAPIKey         *string `json:"netlas_api_key"`
		FOFAAPIKey           *string `json:"fofa_api_key"`
		WebSearchProxy       *string `json:"web_search_proxy"`   // dedicated egress proxy (http/https/socks5); null = unchanged, "" = clear
		GlobalProxy          *string `json:"global_proxy"`       // global egress proxy (http/https/socks5); null = unchanged, "" = clear (direct)
		PythonInterp         *string `json:"python_interpreter"` // python interpreter path for the custom script tool
		Workers              *int    `json:"workers"`            // number of concurrent worker agents (>0); applies to tasks started afterwards
		// Task concurrency cap: max number of simultaneously running tasks. Off = unlimited; once on, new tasks over the cap are queued and start automatically when a slot frees up.
		ConcurrencyEnabled *bool `json:"task_concurrency_enabled"`
		ConcurrencyLimit   *int  `json:"task_concurrency_limit"`
		// LLM round-robin (failover) switch + "fall back to the round-robin chain when the bound profile fails" switch. Both need
		// a provider chain rebuild to take effect, via the changed → applyLLM path below.
		LLMPoolEnabled      *bool `json:"llm_pool_enabled"`
		LLMPoolBindFallback *bool `json:"llm_pool_bind_fallback"`
		// Constraint injection scope switch (both on by default); takes effect immediately (planner/worker read it each round), no agent rebuild needed.
		ConstraintsInjectPlanner *bool `json:"constraints_inject_planner"`
		ConstraintsInjectWorker  *bool `json:"constraints_inject_worker"`
		// Experimental: noa context compaction switch (off by default); read per run, applies to runs started afterwards, no agent rebuild needed.
		NoaCompaction *bool `json:"noa_compaction"`
		// Global vulnerability IM push settings. All three are read once per round by the delivery engine, so changes take effect immediately
		// and need neither an agent rebuild nor a restart.
		NotifyEnabled    *bool   `json:"notify_enabled"`
		NotifyBaseURL    *string `json:"notify_public_base_url"`
		NotifyDigestMins *int    `json:"notify_digest_interval_min"`
		// Global browser flow lists. An identity/SSO host list and one OOB
		// collaborator host, declared once per deployment: redirects to them are
		// followed and observed but never promoted into task scope. null leaves the
		// stored value alone, "" clears it.
		BrowserFlowHosts        *string `json:"browser_flow_hosts"`
		BrowserCollaboratorHost *string `json:"browser_collaborator_host"`
		EgressScopeMode         *string `json:"egress_scope_mode"`
		HackerOneUsername       *string `json:"hackerone_username"`
		// Target noise profile: off|quiet|balanced|aggressive; null = unchanged. Applies to the next request, no agent rebuild.
		NoiseProfile *string `json:"noise_profile"`
		// Submission floor: medium|low|info; null = unchanged. Access-control classes (IDOR/BOLA/BFLA/authz) sit one step below the configured floor.
		SubmissionFloorMinSeverity *string `json:"submission_floor_min_severity"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// Validated before any other field is written, so a bad value changes nothing.
	if req.NoiseProfile != nil {
		noise, ok := egress.ProfileByName(*req.NoiseProfile)
		if !ok {
			writeErr(w, 400, "noise_profile must be off, quiet, balanced or aggressive")
			return
		}
		if err := s.m.pg.SetSetting(settingNoiseProfile, noise.Name); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		egress.SetProfile(noise)
	}
	if req.EgressScopeMode != nil {
		mode, err := normalizeEgressScopeMode(*req.EgressScopeMode)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		if err := s.m.pg.SetSetting(egressScopeModeSetting, mode); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.HackerOneUsername != nil {
		user, err := normalizeHackerOneUsernameSetting(*req.HackerOneUsername)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		previous := hackeroneUsernameSettingValue(s.m.pg)
		if err := s.m.pg.SetSetting(settingHackerOneUsername, user); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if previous != user {
			// Re-resolve wire-level researcher headers and rebuild agent prompts
			// for active tasks so a mid-run handle correction takes effect without
			// waiting for a restart.
			s.reapplyTaskPolicyRuntimes()
		}
	}
	if req.SubmissionFloorMinSeverity != nil {
		floor, ok := normalizeSubmissionFloor(*req.SubmissionFloorMinSeverity)
		if !ok {
			writeErr(w, 400, "submission_floor_min_severity must be medium, low or info")
			return
		}
		if err := s.m.pg.SetSetting(settingSubmissionFloor, floor); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	// Global browser flow lists: the owner ruling makes these set-once deployment
	// settings, so they are writable here and never derived from task scope. An
	// entry that is not a bare hostname is a client error rather than a silently
	// dropped line, so an operator cannot believe a provider is declared when the
	// gate refuses it.
	if req.BrowserFlowHosts != nil {
		if err := s.setBrowserFlowHosts(*req.BrowserFlowHosts); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	if req.BrowserCollaboratorHost != nil {
		if err := s.setBrowserCollaboratorHost(*req.BrowserCollaboratorHost); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	if req.ConstraintsInjectPlanner != nil {
		if err := s.m.pg.SetBool(settingConstraintsInjectPlanner, *req.ConstraintsInjectPlanner); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.ConstraintsInjectWorker != nil {
		if err := s.m.pg.SetBool(settingConstraintsInjectWorker, *req.ConstraintsInjectWorker); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.NoaCompaction != nil {
		// Parser read per run; switching takes effect for runs started afterwards without an applyLLM rebuild.
		if err := s.m.SetNoaCompaction(*req.NoaCompaction); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	// Push global settings: the delivery engine re-reads them each round, so they take effect immediately without a restart.
	if req.NotifyEnabled != nil {
		if err := s.m.pg.SetBool(settingNotifyEnabled, *req.NotifyEnabled); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.NotifyBaseURL != nil {
		// Always trim the trailing slash: callback links are built with fmt.Sprintf("%s/function/..."),
		// keeping the trailing slash produces double-slash paths like "//function/...".
		base := trimTrailingSlash(strings.TrimSpace(*req.NotifyBaseURL))
		if base != "" && !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
			writeErr(w, 400, "callback URL must start with http:// or https://")
			return
		}
		if err := s.m.pg.SetSetting(settingNotifyPublicBaseURL, base); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.NotifyDigestMins != nil {
		// Floor of 1 minute: a shorter interval amounts to realtime push, in which case the channel should just use realtime mode.
		if *req.NotifyDigestMins < 1 || *req.NotifyDigestMins > 24*60 {
			writeErr(w, 400, "digest interval must be between 1 and 1440 minutes")
			return
		}
		if err := s.m.pg.SetSetting(settingNotifyDigestMinutes, strconv.Itoa(*req.NotifyDigestMins)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.Workers != nil {
		if err := s.m.SetWorkers(*req.Workers); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	if req.ConcurrencyEnabled != nil || req.ConcurrencyLimit != nil {
		// Partial PUT: fall back to the current value for omitted fields so changing one does not reset another.
		curOn, curLimit := s.m.ConcurrencyLimit()
		if curLimit == 0 {
			curLimit = defaultConcurrencyLimit
		}
		on, limit := curOn, curLimit
		if req.ConcurrencyEnabled != nil {
			on = *req.ConcurrencyEnabled
		}
		if req.ConcurrencyLimit != nil {
			limit = *req.ConcurrencyLimit
		}
		if err := s.m.SetConcurrency(on, limit); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		// Reconcile once right away: release all queued tasks when disabled, start replacements when the cap is raised, without waiting for the next tick.
		go s.reconcileConcurrency()
	}
	if req.PythonInterp != nil {
		if err := s.m.pg.SetSetting(settingPythonInterp, strings.TrimSpace(*req.PythonInterp)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.LLMRecord != nil {
		// The recorder reads this flag on every call; switching takes effect immediately without an applyLLM rebuild.
		if err := s.m.SetLLMRecordEnabled(*req.LLMRecord); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.AccountAutoApprove != nil {
		// The account gate reads this setting on every call, so switching takes effect immediately.
		if err := s.m.pg.SetBool(settingAccountAutoApprove, *req.AccountAutoApprove); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.BrowserAutoApprove != nil {
		// The browser approval flow reads this setting on every call, so switching takes effect immediately.
		if err := s.m.pg.SetBool(settingBrowserAutoApprove, *req.BrowserAutoApprove); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	changed := false
	prevTrafficOn := s.m.TrafficEnabled()
	prevGlobalProxy := s.m.GlobalProxy()
	trafficChanged := false
	globalProxyChanged := false
	if req.LLMPoolEnabled != nil {
		if err := s.m.SetLLMPoolEnabled(*req.LLMPoolEnabled); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		changed = true // the provider chain itself changes shape → rebuild
	}
	if req.LLMPoolBindFallback != nil {
		if err := s.m.SetLLMPoolBindFallback(*req.LLMPoolBindFallback); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		changed = true
	}
	if req.LLMPoolEnabled != nil || req.LLMPoolBindFallback != nil {
		// Pinned tasks' planner/worker and per-profile chat agents hold providers
		// built under the OLD switch state — drop them so they pick up the new one.
		s.invalidateProfileAgents()
	}
	if req.AgentTrafficBinding != nil {
		if err := s.m.pg.SetBool(settingAgentTrafficBinding, *req.AgentTrafficBinding); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.TrafficCapture != nil {
		if !*req.TrafficCapture {
			// Capture is the evidence plane: disabling it mid-hunt silently makes every
			// subsequent finding unverifiable. Make that an explicit operator decision.
			running := 0
			// XC-12: this count gates disabling the evidence plane. A failed
			// scan must fail closed (unknown running count), not read as 0
			// and silently allow the disable.
			if err := s.m.pg.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE kind='intent' AND state='running'`).Scan(&running); err != nil {
				log.Printf("[settings] count running intents before disabling traffic capture: %v", err)
				writeErr(w, 500, "could not verify running intents before disabling traffic capture")
				return
			}
			if running > 0 && r.URL.Query().Get("force") != "1" {
				writeErr(w, 409, fmt.Sprintf("traffic capture is the evidence plane and %d intent(s) are running; pause the tasks or POST with ?force=1 to disable it deliberately (new findings will then be unverifiable)", running))
				return
			}
			log.Printf("[settings] traffic capture disabled by operator (%d running intents; force=%q)", running, r.URL.Query().Get("force"))
		}
		if err := s.m.SetTrafficEnabled(*req.TrafficCapture); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		trafficChanged = true
		changed = true
		// Cached per-profile providers may have been built while the recorder
		// was not considered live; drop them so every path revalidates.
		s.invalidateProfileAgents()
	}
	if req.GlobalProxy != nil {
		// Validation failure (bad scheme/host) is a client error, not a 500.
		if err := s.m.SetGlobalProxy(*req.GlobalProxy); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		globalProxyChanged = true
		changed = true // capture-off egress is baked into agents at build time → rebuild
	}
	if req.WebSearchEnabled != nil || req.WebSearchBackend != nil || req.BraveKey != nil || req.TavilyKey != nil || req.WebSearchProxy != nil {
		// Fill unspecified fields from current state so a partial PUT doesn't reset them.
		on, backend, _, _, _ := s.m.WebSearch()
		if req.WebSearchEnabled != nil {
			on = *req.WebSearchEnabled
		}
		if req.WebSearchBackend != nil {
			backend = *req.WebSearchBackend
		}
		if err := s.m.SetWebSearch(on, backend, req.BraveKey, req.TavilyKey, req.WebSearchProxy); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		changed = true
	}
	// Service-intel provider keys are read per call by the tool, so persisting them
	// needs neither an agent rebuild nor a restart. Values never come back out: the
	// settings payload only reports whether each provider is configured.
	for _, item := range []struct {
		name  string
		value *string
	}{
		{settingShodanAPIKeys, req.ShodanAPIKeys},
		{settingVirusTotalAPIKeys, req.VirusTotalAPIKeys},
		{settingSecTrailsKey, req.SecurityTrailsAPIKey},
		{settingURLScanKey, req.URLScanAPIKey},
		{settingLeakIXAPIKey, req.LeakIXAPIKey},
		{settingNetlasAPIKey, req.NetlasAPIKey},
		{settingFOFAAPIKey, req.FOFAAPIKey},
	} {
		if item.value == nil {
			continue
		}
		value := strings.TrimSpace(*item.value)
		if item.name == settingFOFAAPIKey && value != "" && !strings.Contains(value, ":") {
			writeErr(w, 400, "fofa_api_key must be in email:key form")
			return
		}
		if err := s.m.pg.SetSetting(item.name, value); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if changed {
		// rebuild agents so the new proxy/tools/prompt/web-search take hold (only if LLM configured).
		s.cfgMu.Lock()
		cfg, on := s.llmCfg, s.llmOn
		s.cfgMu.Unlock()
		if on {
			if err := s.applyLLM(cfg); err != nil {
				if trafficChanged {
					if rbErr := s.m.SetTrafficEnabled(prevTrafficOn); rbErr != nil {
						log.Printf("[settings] rollback traffic_capture failed: %v", rbErr)
					}
				}
				if globalProxyChanged {
					if rbErr := s.m.SetGlobalProxy(prevGlobalProxy); rbErr != nil {
						log.Printf("[settings] rollback global_proxy failed: %v", rbErr)
					}
				}
				if trafficChanged || globalProxyChanged {
					s.invalidateProfileAgents()
				}
				writeErr(w, 500, err.Error())
				return
			}
		}
	}
	writeJSON(w, 200, s.settingsPayload())
}

// testWebSearch runs a real "test" search with the given (or currently saved)
// backend/proxy/key to verify the config can actually reach a search backend —
// mirroring testLLM. Backend/proxy come from the request (so the form's unsaved
// edits are tested); empty API keys fall back to stored values so the user need
// not retype them. Always 200 with {ok, error?, count?, backend?}.
func (s *Server) testWebSearch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Backend   string `json:"web_search_backend"`
		Proxy     string `json:"web_search_proxy"`
		BraveKey  string `json:"brave_search_api_key"`
		TavilyKey string `json:"tavily_search_api_key"`
	}
	// Empty body is fine — fall back entirely to the saved config below.
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
		writeErr(w, 400, err.Error())
		return
	}
	_, backend, storedBraveKey, storedTavilyKey, _ := s.m.WebSearch()
	if strings.TrimSpace(req.Backend) != "" {
		backend = req.Backend
	}
	// Proxy is taken from the form as-is (empty = direct), so testing reflects exactly
	// what's shown — including an intentional "clear proxy to test direct" before saving.
	proxy := strings.TrimSpace(req.Proxy)
	// API keys are secrets the form omits when already saved, so fall back to stored.
	braveKey := storedBraveKey
	if strings.TrimSpace(req.BraveKey) != "" {
		braveKey = req.BraveKey
	}
	tavilyKey := storedTavilyKey
	if strings.TrimSpace(req.TavilyKey) != "" {
		tavilyKey = req.TavilyKey
	}
	cfg := actool.WebSearchConfig{Backend: backend, BraveAPIKey: braveKey, TavilyAPIKey: tavilyKey, Proxy: proxy}
	// Hard cap so a slow/blocked proxy can't hang the request.
	wall := 30 * time.Second
	// DeepSeek credentials are not in the form, they come from the currently active LLM profile; and every search runs one
	// model inference, so the generic 30s cap is too tight and is relaxed here. Do not pre-judge whether the config works — this test
	// is the user's own way to confirm; when it really fails, the error below is more informative than a guess.
	probeQuery := "test"
	if strings.TrimSpace(backend) == deepSeekWebSearchBackend {
		cfg.DeepSeekBaseURL, cfg.DeepSeekAPIKey, cfg.DeepSeekModel = s.m.deepSeekSearchCreds()
		wall = 120 * time.Second
		// The search term is decided by the model on DeepSeek's side; a vague "test" makes it skip search and answer directly.
		probeQuery = "DeepSeek company official website"
	}
	ctx, cancel := context.WithTimeout(r.Context(), wall)
	defer cancel()
	results, err := actool.WebSearchProbe(ctx, cfg, probeQuery, 3)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error(), "backend": backend})
		return
	}
	if len(results) == 0 {
		writeJSON(w, 200, map[string]any{"ok": false, "error": "search returned 0 results (possibly rate-limited or the proxy is unreachable)", "backend": backend})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "count": len(results), "backend": backend})
}

// mainSessions lists the task's main-agent conversation segments (newest-first) and
// the current one. The frontend renders these as switchable sessions under Main Agent.
func (s *Server) mainSessions(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	list, err := t.Store.ListMainSessions()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	current := 0
	if len(list) > 0 {
		current = list[0].Seq // newest-first
	}
	writeJSON(w, 200, map[string]any{"sessions": list, "current": current})
}

// newMainSession starts a fresh main-agent conversation segment. Only the segment
// counter advances — the task's exploration graph, assets and goal are untouched, so
// the main agent continues over the same task with a clean transcript/context.
func (s *Server) newMainSession(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	if s.engine.IsDeleting(t.ID) {
		writeErr(w, 409, "Task is being deleted, cannot create a new conversation")
		return
	}
	m, err := t.Store.NewMainSession()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"seq": m.Seq, "created_at": rfc3339(m.CreatedAt), "current": m.Seq})
}

func (s *Server) chat(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	if s.engine.IsDeleting(t.ID) {
		writeErr(w, 409, "Task is being deleted, cannot send new messages")
		return
	}
	// Note: a paused task does not block the Main Agent conversation. The Main Agent orchestration conversation is independent of the planner/
	// worker pause, so chatting can continue while paused (pausing only terminates the in-flight round, see control()).
	var req struct {
		Message     string           `json:"message"`
		Attachments []chatAttachment `json:"attachments,omitempty"` // files uploaded in mode 1 (paths relative to the task workdir)
		Seg         *int             `json:"seg,omitempty"`         // target main-conversation segment; default = latest segment
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	agentMessage, ok := s.prepareChatMentionMessage(w, req.Message)
	if !ok {
		return
	}
	// Admission is serialized with deletion's chat cancellation. Mark every chat
	// turn busy before its first activity/file write, including rule-mode turns.
	// If deletion wins the race, the second barrier check rejects this request.
	s.chatMu.Lock()
	if s.engine.IsDeleting(t.ID) {
		s.chatMu.Unlock()
		writeErr(w, 409, "Task is being deleted, cannot send new messages")
		return
	}
	if s.chatBusy[t.ID] {
		s.chatMu.Unlock()
		writeErr(w, 409, "Main Agent is still processing the previous message, please wait")
		return
	}
	ctx, cancel := context.WithCancelCause(s.ctx)
	ctx = intercept.WithReviewContext(ctx, "", intercept.ReviewBackground{Source: intercept.BackgroundUserMessage, Text: req.Message})
	s.chatBusy[t.ID] = true
	s.chatCancel[t.ID] = cancel
	s.chatMu.Unlock()

	// The turn belongs to whichever main-agent segment the user is chatting in (any
	// segment is interactive, like the top-level chat conversations). Stamp every
	// mainagent row with it so this turn's transcript + activity land in that segment.
	// Missing seg (older clients) falls back to the newest segment.
	mainSeg := 0
	if req.Seg != nil && *req.Seg >= 0 {
		mainSeg = *req.Seg
	} else {
		mainSeg, _ = t.Store.CurrentMainSeg()
	}
	segPtr := &mainSeg

	// Persist + broadcast the human turn so the Main Agent orchestration conversation survives page
	// reloads and updates live: the conversation lives in the activity stream as
	// worker="mainagent" (the per-task activity table, replayed via SSE). With
	// attachments, the activity's Detail carries {text, attachments} so the transcript
	// renders attachment cards.
	humanTurn := userActivityWithAttachments("mainagent", req.Message, req.Attachments)
	humanTurn.MainSeg = segPtr
	s.engine.emitActivity(t, humanTurn)
	var ma *agent.MainAgent
	if s.taskRuntimeAvailable(t, "mainagent") {
		ma = s.agentsForTask(t).main
	}
	if ma != nil {
		// Run the agent on a per-turn cancellable ctx (NOT r.Context()): the turn can
		// take minutes (multi-tool loop), and binding it to the request lifecycle meant
		// a page reload / proxy timeout cancelled it mid-run ("context canceled"). The
		// steps + final answer stream back live via SSE (worker="mainagent"), so the
		// handler returns immediately and the browser never needs to hold the request.
		go func() {
			defer func() {
				s.finishTaskChat(t.ID, cancel)
			}()
			// emit every step (thinking/tool_use/tool_result/text/result) so the main
			// agent session shows its work live, like worker/planner. The final answer
			// is the captured "result" step — no separate reply emit (would duplicate).
			emit := func(rec db.Activity) {
				rec.MainSeg = segPtr
				s.engine.emitActivity(t, rec)
			}
			maTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
			resume := func() { s.reviveTask(t) } // set_goals added a goal → pull the task back to running
			// Append the list of ABSOLUTE paths of uploaded attachments to the message sent to the agent, which opens them with Read/Bash.
			// taskDir = the agent's working directory (CWD), consistent with chatUpload's write path and ensureRunDir.
			taskDir := filepath.Join(s.m.dir, "tasks", t.ID)
			agentMsg := composeAgentMessage(agentMessage, req.Attachments, taskDir)
			s.engine.BeginLLMCall(t.ID)
			_, err := ma.Chat(ctx, maTaskID, mainSeg, s.m.Assets(), t.Store, t.goalText(), agentMsg, emit, t.Notify, resume, t.NotifyGoal, t.NotifyHint)
			s.engine.EndLLMCall(t.ID)
			if err != nil && ctx.Err() == nil {
				s.engine.emitActivity(t, db.Activity{Worker: "mainagent", Kind: "text", IsError: true, Summary: "(Main Agent error: " + err.Error() + ")", MainSeg: segPtr})
			}
		}()
		writeJSON(w, 202, map[string]any{"status": "accepted", "mode": "llm"})
		return
	}
	reply := s.fallbackChat(t, req.Message)
	s.engine.emitActivity(t, db.Activity{Worker: "mainagent", Kind: "text", Summary: reply, MainSeg: segPtr})
	s.finishTaskChat(t.ID, cancel)
	writeJSON(w, 200, map[string]any{"reply": reply, "mode": "rule"})
}

func (s *Server) cancelTaskChat(taskID string, cause error) bool {
	s.chatMu.Lock()
	cancel := s.chatCancel[taskID]
	if cancel != nil {
		cancel(cause)
	}
	canceled := cancel != nil
	prefix := "task:" + taskID + ":"
	for k, cfn := range s.chatCancel {
		if strings.HasPrefix(k, prefix) && cfn != nil {
			cfn(cause)
			canceled = true
		}
	}
	s.chatMu.Unlock()
	return canceled
}

func (s *Server) finishTaskChat(taskID string, cancel context.CancelCauseFunc) {
	cancel(agent.AbortChatTurnFinished)
	s.chatMu.Lock()
	delete(s.chatBusy, taskID)
	delete(s.chatCancel, taskID)
	s.chatMu.Unlock()
}

// taskChatStatus reports the authoritative state of the task's main-agent turn.
// Activity timestamps are not a reliable proxy because a tool or LLM call may run
// for minutes without emitting an intermediate frame.
func (s *Server) taskChatStatus(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	s.chatMu.Lock()
	running := s.chatBusy[t.ID]
	s.chatMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]bool{"running": running})
}

// stopChat aborts the in-flight main-agent turn for a task (manual stop button).
// Mirrors pgStopConversation: cancels only the current turn; planner/workers are
// unaffected and continue running. The user can send a new message immediately.
func (s *Server) stopChat(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.cancelTaskChat(t.ID, agent.AbortChatStoppedByUser) {
		writeJSON(w, 200, map[string]any{"status": "idle"})
		return
	}
	writeJSON(w, 200, map[string]any{"status": "stopping"})
}

// fallbackChat is the no-LLM human-steering handler: simple commands + situation summary.
func (s *Server) fallbackChat(t *Task, msg string) string {
	m := strings.TrimSpace(msg)
	lower := strings.ToLower(m)
	switch {
	case strings.HasPrefix(lower, "intent"):
		text := strings.TrimSpace(strings.TrimPrefix(lower, "intent"))
		_, _ = t.Store.AddIntent(map[string]any{"summary": text}, 9, nil, "human")
		return "Injected a high-priority intent: " + text
	case strings.HasPrefix(lower, "hint"):
		text := strings.TrimSpace(strings.TrimPrefix(lower, "hint"))
		_, _ = t.Store.AddNode(db.KindHint, map[string]any{"text": text}, 0, "active", "human", nil)
		return "Hint recorded, the planner will read it next round: " + text
	default:
		assetCounts, _ := s.m.Assets().CountsByType()
		assets := 0
		for _, c := range assetCounts {
			assets += c
		}
		fnd, _ := t.Store.ListByKind(db.KindFinding, 1000)
		fr, _ := t.Store.Frontier(1000)
		return fmt.Sprintf("(rule mode, no LLM configured) Current situation: %d assets, %d unclaimed intents, %d confirmed findings.\nAvailable commands: \"intent ...\" to inject an intent, \"hint ...\" to give the planner a hint.", assets, len(fr), len(fnd))
	}
}

func (s *Server) getReport(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	md := report.Markdown(s.reportInput(r.Context(), t))
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.WriteHeader(200)
	_, _ = w.Write([]byte(md))
}

// validateReport runs the delivery gate over the same document getReport would
// serve and returns its verdict instead of the document. A delivery flow calls
// this before submitting; errors block, warnings need an operator decision.
func (s *Server) validateReport(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	res := report.Gate(report.Markdown(s.reportInput(r.Context(), t)))
	if res.Errors == nil {
		res.Errors = []string{}
	}
	if res.Warnings == nil {
		res.Warnings = []string{}
	}
	writeJSON(w, 200, map[string]any{"ok": res.OK(), "errors": res.Errors, "warnings": res.Warnings})
}

// reportInput assembles the report document's inputs: findings, asset counts,
// and the captured traffic bound to each finding.
func (s *Server) reportInput(ctx context.Context, t *Task) report.Input {
	findings, _ := t.Store.ListByKind(db.KindFinding, 1000) // vulnerabilities only (facts are a separate KindFact and do not enter the report)
	// Leave out what an operator already ruled out. The node payload alone cannot say
	// this: triage state lives in the findings row, so a rejected, duplicated, ignored or
	// quarantined finding would otherwise ship as if it were evidence.
	if len(findings) > 0 {
		if pg := s.programsDB(); pg != nil {
			if taskID, perr := strconv.ParseInt(t.ID, 10, 64); perr == nil && taskID > 0 {
				if statuses, serr := pg.FindingStatusByNode(taskID); serr == nil && len(statuses) > 0 {
					kept := findings[:0]
					for _, n := range findings {
						if st, found := statuses[n.ID]; found && !db.DeliverableFindingStatus(st) {
							continue
						}
						kept = append(kept, n)
					}
					findings = kept
				}
			}
		}
	}

	counts := map[string]int{}
	for _, ty := range []string{"root_domain", "ip", "subdomain", "app", "service", "endpoint"} {
		ns, _ := s.m.Assets().QueryByType(ty, 100000, 0)
		if len(ns) > 0 {
			counts[ty] = len(ns)
		}
	}
	return report.Input{
		Title: t.Description, Goal: t.goalText(), GeneratedAt: time.Now(),
		AssetCounts: counts, Findings: findings, Evidence: s.reportEvidence(ctx, t),
		StandaloneReport: s.reportStandaloneFindingReport(t),
	}
}

func (s *Server) reportStandaloneFindingReport(t *Task) func(*db.Node) string {
	if s == nil || s.m == nil || s.m.pg == nil || t == nil {
		return nil
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	meta, _ := s.m.pg.FindingMetaByNodeID(taskID)
	return func(node *db.Node) string {
		if node == nil {
			return ""
		}
		m, ok := meta[node.ID]
		if !ok || m.ID == 0 {
			return ""
		}
		f, err := s.m.pg.GetFinding(m.ID)
		if err != nil || f == nil {
			return ""
		}
		return f.Report
	}
}

// reportEvidence binds captured traffic into the report. The exploration nodes
// carry the node id, not the standalone finding id, so resolve it through the
// task's finding mapping and pull each finding's bound evidence snapshots. A
// finding with no bindings is reported as model-authored instead of pretending
// proof.
func (s *Server) reportEvidence(ctx context.Context, t *Task) func(*db.Node) []report.CapturedExchange {
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	meta, _ := s.m.pg.FindingMetaByNodeID(taskID)
	return func(node *db.Node) []report.CapturedExchange {
		m, ok := meta[node.ID]
		if !ok || m.ID == 0 {
			return nil
		}
		traffic, err := s.m.pg.GetFindingTraffic(ctx, m.ID)
		if err != nil || traffic == nil {
			return nil
		}
		store := s.evidenceStore()
		out := make([]report.CapturedExchange, 0, len(traffic.Bindings))
		for _, b := range traffic.Bindings {
			reqBody, reqTruncated := readEvidenceBody(store, b.Snapshot, "request", maxReportBodyBytes)
			respBody, respTruncated := readEvidenceBody(store, b.Snapshot, "response", maxReportBodyBytes)
			out = append(out, report.CapturedExchange{
				Role: b.Role, Note: b.Note,
				Method: b.Snapshot.Method, URL: b.Snapshot.URL, Status: b.Snapshot.Status,
				ReqHead: b.Snapshot.ReqHead, RespHead: b.Snapshot.RespHead,
				ReqBody: reqBody, RespBody: respBody,
				ReqBodyTruncated: reqTruncated, RespBodyTruncated: respTruncated,
				ReqLen: b.Snapshot.ReqLen, RespLen: b.Snapshot.RespLen,
			})
		}
		return out
	}
}

func (s *Server) getAudit(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, []any{})
		return
	}
	writeJSON(w, 200, map[string]any{"entries": t.Guard.Audit(), "attributions": t.Guard.Attributions()})
}

// GET /api/audit/verify recomputes the tamper-evident decision chain
// (audit_chain_log) from its own rows and reports the first link, if any, whose
// hash no longer matches its content and position. Read-only.
func (s *Server) auditChainVerify(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	res, err := pg.VerifyAuditChain()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, res)
}

// gc is a no-op stub (GC not yet implemented in the new asset store).
func (s *Server) gc(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"removed": 0})
}

// --- utils ---

// normalizeCORSOrigin accepts only a serialized http(s) origin with no path,
// userinfo, query, fragment, or wildcard. It lowercases/normalizes default
// ports so an app's Origin header compares equal to a configured origin.
func normalizeCORSOrigin(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.EqualFold(raw, "null") || strings.Contains(raw, "*") {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.User != nil ||
		(u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	if host == "" || strings.Contains(host, "*") {
		return ""
	}
	port := u.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		return scheme + "://" + host + ":" + port
	}
	return scheme + "://" + host
}

// corsAllowedOrigins reads exact trusted console origins from
// OBSIDRA_CORS_ORIGINS (comma/whitespace separated). When the variable is
// unset it defaults to the dev frontend origins used by dev.sh; when it is set
// (including empty) it replaces the defaults so production can lock CORS down.
func corsAllowedOrigins() []string {
	raw, configured := os.LookupEnv("OBSIDRA_CORS_ORIGINS")
	if !configured {
		raw = "http://localhost:5173 http://127.0.0.1:5173"
	}
	seen := map[string]bool{}
	out := make([]string, 0, 2)
	for _, entry := range strings.Fields(strings.ReplaceAll(raw, ",", " ")) {
		origin := normalizeCORSOrigin(entry)
		if origin == "" || seen[origin] {
			continue
		}
		seen[origin] = true
		out = append(out, origin)
	}
	return out
}

// corsOriginAllowed returns the normalized origin only when it exactly matches
// the trusted allowlist. Arbitrary origins (including localhost:3000 and
// "null") are never reflected.
func corsOriginAllowed(origin string) (string, bool) {
	normalized := normalizeCORSOrigin(origin)
	if normalized == "" {
		return "", false
	}
	for _, allowed := range corsAllowedOrigins() {
		if normalized == allowed {
			return normalized, true
		}
	}
	return "", false
}

// cors handles browser CORS only (CSRF checks live in separate middleware).
// Credentialed requests from an allowlisted console origin receive an exact
// ACAO plus Access-Control-Allow-Credentials; all other origins receive no
// ACAO/ACAC (never a wildcard with credentials). OPTIONS is answered here
// before auth, while actual requests still pass through the rest of Handler.
func cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Vary", "Origin")
		w.Header().Set("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type,Authorization")
		if origin, ok := corsOriginAllowed(r.Header.Get("Origin")); ok {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(204)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"error": msg})
}

func atoiDefault(s string, d int) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return d
}
