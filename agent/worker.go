package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"obsidra-sdk/agentcore"
	"obsidra-sdk/harness"
	"obsidra-sdk/llm"
	"obsidra-sdk/permission"
	actool "obsidra-sdk/tool"
	"obsidra-sdk/transcript"
	"obsidra/db"
	"obsidra/egress"
	"obsidra/intercept"
	"obsidra/llmpool"
	"obsidra/netguard"
	"obsidra/uapool"
)

// Worker is an LLM work agent (docs §4.4): it claims ONE intent, completes it
// with real tools (Bash: kali tooling through the recording proxy), writes the
// FACTS it found back into the graph, and stops. It does NOT generate new
// directions (that is the planner's job) and does NOT keep exploring toward the
// goal on its own. Multiple workers run concurrently as goroutines.
// WebSearchOpts is the web-search backend selection the server pushes into each
// agent (planner/worker/main). Enabled=false leaves the web_search tool off.
// Backend is "ddgs" (no key), "brave-free" (BraveKey required), "tavily"
// (TavilyKey required), or "deepseek" (DeepSeek* required, filled from the
// active LLM profile). It maps directly onto agentcore.Options.
// Proxy is a dedicated egress proxy for the search request (http/https/socks5),
// independent of the traffic-recording MITM proxy — set it when the search endpoint
// is only reachable via a VPN/SOCKS proxy. Empty = direct.
//
// Note that the deepseek backend differs in nature from the other three: DeepSeek has no directly callable search API;
// search only exists inside its Anthropic-compatible messages API (the web_search_20250305 server
// tool), so every search consumes one model call, and the search request is issued by DeepSeek's servers -
// it does not go through the local Proxy and leaves no traffic trail.
type WebSearchOpts struct {
	Enabled   bool
	Backend   string
	BraveKey  string
	TavilyKey string
	Proxy     string
	// DeepSeek* comes from the currently active LLM configuration (only the anthropic-format official DeepSeek endpoint),
	// not configured separately - it changes as the LLM configuration switches.
	DeepSeekBaseURL string
	DeepSeekAPIKey  string
	DeepSeekModel   string
}

type Worker struct {
	// visionAnalyze is the server-wired image analysis lane (nil = analyze_image is not offered).
	visionAnalyze   func(ctx context.Context, imagePath, question string) (string, error)
	findingRecorder FindingRecorder
	// captureEnabledFn reports traffic-capture state for the capture-off
	// finding downgrade; nil = unknown = allow (AG-15).
	captureEnabledFn func() bool
	prov             llm.Provider
	model            string
	workDir          string
	proxyAddr        string
	proxyCACert      string            // recording proxy's CA cert path (for WebFetch HTTPS verify)
	uaSuffix         string            // program-required User-Agent suffix (e.g. "(h1)")
	policyHeaders    map[string]string // resolved program-required researcher headers (e.g. HackerOne: handle)
	hexBrainMCP      bool              // HexBrain MCP is enabled and directly visible to this agent
	hexBrainSkill    bool              // the hexbrain skill is visible to this agent (unlocks its MCP tools)
	egressProxies    []string          // per-task egress proxy pool (empty = instance-wide pool)
	webSearch        WebSearchOpts     // web_search tool backend selection (off by default)
	tx               *transcript.Store // raw LLM conversation persistence (nil = off)
	window           int               // context window in tokens (for compaction)
	windowFn         func() int        // optional dynamic task-chain minimum
	maxTurns         int               // max agent turns per run (0 = unlimited)
	// runTimeout is the wall-clock budget for the main exploration of one intent
	// (0 = unlimited). When it fires, the run is cut and a settlement round is
	// forced so already-identified facts get written back instead of being lost.
	runTimeout time.Duration
	// extraTools are host-provided tools (e.g. traffic query, oast) appended to
	// the worker's graph write-back tools.
	extraTools []actool.CoreTool
	// oob is the out-of-band collaborator (nil = the OOB tools are not offered). Wired by
	// the server so a blind class can be proven by the target calling back.
	oob OOBCollaborator
	// huntMemory is cross-task memory (nil = the hunt_memory tool is not offered).
	huntMemory            HuntMemoryStore
	kb                    KBStore // experiential playbook KB (nil = kb tools not offered)
	learningStore         TargetLearningStore
	exchangeVerifier      ExchangeVerifier
	lessonsBlock          string                     // code-owned RSI lesson block; empty = off
	strategyOverlays      []StrategyOverlay          // code-owned active strategy overlays captured at bundle build
	strategySkillOverlays map[string]StrategyOverlay // active skill:<name> overlay provenance+text; applied only after visibility gate
	// visibleSkillsFn resolves the skill directories this worker may auto-route
	// from; nil = unrestricted (legacy). Read per run so visibility toggles take
	// effect without rebuilding cached task agents.
	visibleSkillsFn func() map[string]bool
	// injectConstraints resolves whether this task's operation constraints get
	// injected into the worker system prompt. Read per run so the settings toggle
	// takes effect without rebuilding the agent. nil = inject (default).
	injectConstraints func() bool
	// nonStreamingFn resolves whether this run uses the non-streaming (Complete)
	// path. Read per run so a profile/task toggle takes effect without rebuilding
	// the agent. nil = streaming (default).
	nonStreamingFn func() bool
	// freshContextFn resolves whether this run starts from a clean session with
	// a state pack instead of resuming the prior transcript (see
	// buildWorkerStatePack). Read per run. nil = resume (default).
	freshContextFn func() bool
	// noaEnabledFn resolves whether this run uses the experimental noa context-
	// compression mechanism. Read per run, like nonStreaming. nil = off (built-in
	// compaction).
	noaEnabledFn func() bool
	// maxTokensFn resolves the per-reply output cap in tokens, on the same
	// per-run basis. nil or 0 = send no cap and let the endpoint decide.
	maxTokensFn func() int
	// compactionLimitsFn resolves the per-profile long-run compaction policy
	// (explicit trigger + output-cap reservation). nil = historical defaults.
	compactionLimitsFn func() CompactionLimits
	// cfgMu guards the per-run resolver funcs toggled live from settings
	// (windowFn, nonStreamingFn, freshContextFn, noaEnabledFn, maxTokensFn,
	// injectConstraints): setters lock, readers snapshot (AG-5).
	cfgMu sync.RWMutex
	// notify / notifyHint wake the planner when worker tools like propose_hypothesis
	// or record_capability write leads mid-run. Guarded by notifyMu for concurrent runs.
	notifyMu   sync.RWMutex
	notify     func()
	notifyHint func([]string)
}

type workerNotifyKey struct{}

type workerNotifyCallbacks struct {
	notify     func()
	notifyHint func([]string)
}

// WithWorkerNotify attaches per-task planner wake callbacks to ctx so worker tools
// (propose_hypothesis, record_capability, add_hint) wake the planner without mutating
// shared Worker fields across tasks.
func WithWorkerNotify(ctx context.Context, notify func(), notifyHint func([]string)) context.Context {
	if notify == nil && notifyHint == nil {
		return ctx
	}
	return context.WithValue(ctx, workerNotifyKey{}, workerNotifyCallbacks{
		notify:     notify,
		notifyHint: notifyHint,
	})
}

// SetNotify wires the generic planner-wake callback on this Worker.
func (w *Worker) SetNotify(fn func()) {
	w.notifyMu.Lock()
	w.notify = fn
	w.notifyMu.Unlock()
}

// SetNotifyHint wires the hint/lead planner-wake callback on this Worker.
func (w *Worker) SetNotifyHint(fn func([]string)) {
	w.notifyMu.Lock()
	w.notifyHint = fn
	w.notifyMu.Unlock()
}

func (w *Worker) wireNotifyCallbacks(ctx context.Context, tsx *ToolSet) {
	if tsx == nil {
		return
	}
	w.notifyMu.RLock()
	notifyFn, notifyHintFn := w.notify, w.notifyHint
	w.notifyMu.RUnlock()
	if cb, ok := ctx.Value(workerNotifyKey{}).(workerNotifyCallbacks); ok {
		if cb.notify != nil {
			notifyFn = cb.notify
		}
		if cb.notifyHint != nil {
			notifyHintFn = cb.notifyHint
		}
	}
	if notifyFn != nil {
		tsx.SetNotify(notifyFn)
	}
	if notifyHintFn != nil {
		tsx.SetNotifyHint(notifyHintFn)
	}
}

// WorkerSessionID returns the stable transcript key used by a worker intent.
// Worker slots are reusable, so the intent id (rather than work#N) is the
// session identity. Keep this helper public so the Worker message API and UI
// can refer to exactly the conversation that will be resumed.
func WorkerSessionID(explorationID, intentID int64) string {
	return fmt.Sprintf("obsidra-exp%d-intent%d", explorationID, intentID)
}

const workerChatMarkerPrefix = "<!-- OBSIDRA_WORKER_CHAT:"

func workerChatMarker(requestID string) string {
	return workerChatMarkerPrefix + requestID + " -->"
}

func hasWorkerChatMessage(messages []llm.Message, requestID string) bool {
	marker := workerChatMarker(requestID)
	for _, message := range messages {
		if message.Role == llm.RoleUser && strings.Contains(message.Text(), marker) {
			return true
		}
	}
	return false
}

// SetNonStreaming wires a resolver deciding whether runs use the non-streaming
// model path (true = non-streaming). nil/unset = streaming (default). Read per
// run so a profile or task-chain toggle takes effect without rebuilding.
func (w *Worker) SetNonStreaming(fn func() bool) {
	w.cfgMu.Lock()
	w.nonStreamingFn = fn
	w.cfgMu.Unlock()
}

// SetFreshContext wires a resolver for fresh-context-per-intent runs: true =
// skip transcript resume and start from a compact state pack instead. nil =
// resume (default). Read per run so the toggle takes effect without rebuilding.
func (w *Worker) SetFreshContext(fn func() bool) {
	w.cfgMu.Lock()
	w.freshContextFn = fn
	w.cfgMu.Unlock()
}

func (w *Worker) freshContext() bool {
	w.cfgMu.RLock()
	fn := w.freshContextFn
	w.cfgMu.RUnlock()
	return fn != nil && fn()
}

func (w *Worker) nonStreaming() bool {
	w.cfgMu.RLock()
	fn := w.nonStreamingFn
	w.cfgMu.RUnlock()
	return fn != nil && fn()
}

// SetNoaEnabled wires a resolver deciding whether runs use the experimental noa
// context-compression mechanism. nil/unset = off (built-in compaction). Read per
// run so the settings toggle takes effect without rebuilding the agent.
func (w *Worker) SetNoaEnabled(fn func() bool) {
	w.cfgMu.Lock()
	w.noaEnabledFn = fn
	w.cfgMu.Unlock()
}

func (w *Worker) noaResolver() func() bool {
	w.cfgMu.RLock()
	defer w.cfgMu.RUnlock()
	return w.noaEnabledFn
}

// SetMaxTokens wires a resolver for the per-reply output cap. nil/unset or 0 =
// send no cap and let the endpoint decide. Read per run, like nonStreaming.
func (w *Worker) SetMaxTokens(fn func() int) {
	w.cfgMu.Lock()
	w.maxTokensFn = fn
	w.cfgMu.Unlock()
}

func (w *Worker) maxTokens() int {
	w.cfgMu.RLock()
	fn := w.maxTokensFn
	w.cfgMu.RUnlock()
	if fn == nil {
		return 0
	}
	return fn()
}

// SetCompactionLimitsResolver wires a resolver for the per-profile long-run
// context policy. nil/unset keeps the historical automatic thresholds.
func (w *Worker) SetCompactionLimitsResolver(fn func() CompactionLimits) {
	w.cfgMu.Lock()
	w.compactionLimitsFn = fn
	w.cfgMu.Unlock()
}

func (w *Worker) compactionLimits() CompactionLimits {
	w.cfgMu.RLock()
	fn := w.compactionLimitsFn
	w.cfgMu.RUnlock()
	if fn == nil {
		return CompactionLimits{}
	}
	return fn()
}

// SetConstraintInject wires a resolver deciding whether this task's operation
// constraints get injected into the worker system prompt. nil = inject (default).
func (w *Worker) SetConstraintInject(fn func() bool) {
	w.cfgMu.Lock()
	w.injectConstraints = fn
	w.cfgMu.Unlock()
}

// wantConstraints reports whether constraint injection is enabled (default yes).
func (w *Worker) wantConstraints() bool {
	w.cfgMu.RLock()
	fn := w.injectConstraints
	w.cfgMu.RUnlock()
	return fn == nil || fn()
}

// SetRunTimeout configures the per-intent wall-clock budget for the main
// exploration (0 = unlimited). When it fires, the SDK settlement phase still runs
// so facts are never lost to a timeout. Safe to call before Execute.
func (w *Worker) SetRunTimeout(run time.Duration) {
	w.runTimeout = run
}

// settleWrapUpPrompt is injected by the SDK settlement phase when a worker hits its
// turn/time budget: stop probing, write back what was found, then end with a
// plain-text one-liner (which becomes this run's displayed result).
const settleWrapUpPrompt = "You are about to be terminated because the budget ran out. Do not run any more commands/probes. Do this in order: (1) write back, one by one, what you identified above but have not yet persisted - new assets with insert_assets, exploration conclusions/facts with record_fact, confirmed vulnerabilities with report_finding; if you are mid-chain on a multi-stage exploit, also call record_chain_checkpoint with proven_rungs, traffic_ids, live_state, next_hop, and ruled_out so a continuation worker resumes directly at the next hop; (2) **lastly, in a single plain-text sentence**, summarize what you did and the key conclusions you reached (that sentence is displayed as the result of this run, so be sure to output it)."

// SetLessonsBlock attaches the code-owned RSI lesson block to the worker system prompt.
func (w *Worker) SetLessonsBlock(block string) { w.lessonsBlock = block }

// SetStrategyOverlays attaches immutable strategy overlays captured for this
// worker bundle at build time.
func (w *Worker) SetStrategyOverlays(overlays []StrategyOverlay) {
	w.strategyOverlays = append([]StrategyOverlay(nil), overlays...)
}

// StrategyOverlayProvenance returns the overlays captured by this worker bundle.
func (w *Worker) StrategyOverlayProvenance() []StrategyOverlay {
	return append([]StrategyOverlay(nil), w.strategyOverlays...)
}

// SetStrategySkillOverlays attaches active skill overlay provenance (target,
// version id, artifact SHA-256, text) keyed by skill slug. They replace the
// routed skill digest only after SelectSkillsForIntent and filterVisibleSkills
// have admitted the skill.
func (w *Worker) SetStrategySkillOverlays(overlays map[string]StrategyOverlay) {
	if len(overlays) == 0 {
		w.strategySkillOverlays = nil
		return
	}
	cp := make(map[string]StrategyOverlay, len(overlays))
	for k, v := range overlays {
		if v.Target == "" {
			v.Target = "skill:" + k
		}
		cp[k] = v
	}
	w.strategySkillOverlays = cp
}

// StrategySkillOverlayProvenance returns the active skill overlays
// (target, immutable version id, artifact SHA-256 and text) captured by this
// worker bundle. Text remains omitted from JSON provenance by StrategyOverlay's
// json:"-" tag; in memory it is available for prompt rendering/audit tests.
func (w *Worker) StrategySkillOverlayProvenance() []StrategyOverlay {
	if len(w.strategySkillOverlays) == 0 {
		return nil
	}
	out := make([]StrategyOverlay, 0, len(w.strategySkillOverlays))
	for name, ov := range w.strategySkillOverlays {
		if ov.Target == "" {
			ov.Target = "skill:" + name
		}
		out = append(out, ov)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Target < out[j].Target })
	return out
}

// strategySkillOverlayDigestTexts returns the overlay text handed to the
// routed-skill renderer keyed by slug. Selection/visibility still happens in
// routeWorkerSkillsBlockWithFeedback (unchanged contract); only an already
// admitted skill slug consults this map. Each value is the bounded code-owned
// provenance block for the captured skill overlay.
func (w *Worker) strategySkillOverlayDigestTexts() map[string]string {
	if len(w.strategySkillOverlays) == 0 {
		return nil
	}
	out := make(map[string]string, len(w.strategySkillOverlays))
	for slug, ov := range w.strategySkillOverlays {
		if ov.Target == "" {
			ov.Target = "skill:" + slug
		}
		if rendered := StrategySkillOverlayDigest(ov, workerSkillDigestChars); rendered != "" {
			out[slug] = rendered
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// SetVisibleSkills pins the skill directories this worker may auto-route from.
// nil restores the legacy unrestricted route; an empty slice enables none.
func (w *Worker) SetVisibleSkills(names []string) {
	if names == nil {
		w.SetVisibleSkillsResolver(nil)
		return
	}
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	w.SetVisibleSkillsResolver(func() map[string]bool { return m })
}

// SetVisibleSkillsResolver reads the allowed skill directories at prompt-build
// time so operator visibility changes apply to already-cached task agents.
func (w *Worker) SetVisibleSkillsResolver(fn func() map[string]bool) {
	w.cfgMu.Lock()
	w.visibleSkillsFn = fn
	w.cfgMu.Unlock()
}

func (w *Worker) currentVisibleSkills() map[string]bool {
	w.cfgMu.RLock()
	fn := w.visibleSkillsFn
	w.cfgMu.RUnlock()
	if fn == nil {
		return nil
	}
	return fn()
}

func NewWorker(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int, extra ...actool.CoreTool) *Worker {
	return &Worker{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns, extraTools: extra}
}

// defaultToolsExcept returns actool.DefaultTools() minus the named tools (by
// CoreTool.Name()). Used to trim SDK default tools an agent shouldn't have.
func defaultToolsExcept(exclude ...string) []actool.CoreTool {
	drop := make(map[string]bool, len(exclude))
	for _, n := range exclude {
		drop[n] = true
	}
	all := actool.DefaultTools()
	out := make([]actool.CoreTool, 0, len(all))
	for _, t := range all {
		if !drop[t.Name()] {
			out = append(out, t)
		}
	}
	return out
}

func (w *Worker) SetCompactionWindowResolver(fn func() int) {
	w.cfgMu.Lock()
	w.windowFn = fn
	w.cfgMu.Unlock()
}

func (w *Worker) compactionWindow() int {
	w.cfgMu.RLock()
	fn := w.windowFn
	w.cfgMu.RUnlock()
	if fn != nil {
		return fn()
	}
	return w.window
}

// SetProxy configures the recording proxy address that workers route target
// traffic through, plus the CA cert path WebFetch trusts to verify HTTPS through
// that MITM proxy. Empty addr disables the hint.
func (w *Worker) SetProxy(addr, caCert string) { w.proxyAddr, w.proxyCACert = addr, caCert }

// SetUASuffix installs the program-required User-Agent suffix (e.g. "(h1)") so every
// subprocess default and WebFetch identity carries it.
func (w *Worker) SetUASuffix(s string) { w.uaSuffix = s }

// SetPolicyHeaders installs the resolved program-required researcher headers
// (for example HackerOne: bugdotexe) so the worker prompt states the exact
// values instead of leaving the model to guess a placeholder.
func (w *Worker) SetPolicyHeaders(headers map[string]string) { w.policyHeaders = headers }

// SetHexBrainAvailability records whether HexBrain's MCP and skill are visible
// to this worker so the prompt can tell it when to load the research tools.
func (w *Worker) SetHexBrainAvailability(mcpVisible, skillVisible bool) {
	w.hexBrainMCP = mcpVisible
	w.hexBrainSkill = skillVisible
}

// SetOOB wires the out-of-band collaborator, making oob_create/oob_hits available to this
// worker. nil keeps them out of the tool list entirely.
func (w *Worker) SetOOB(c OOBCollaborator) { w.oob = c }

// SetHuntMemory wires cross-task memory so the worker can recall what earlier tasks
// learned about the hosts it is about to touch. nil keeps the tool out of the list.
func (w *Worker) SetHuntMemory(m HuntMemoryStore) { w.huntMemory = m }

// SetKB wires the experiential playbook KB into the worker's toolset.
func (w *Worker) SetKB(m KBStore) { w.kb = m }

// SetTargetLearningStore wires evidence-gated expiring memory into the worker.
func (w *Worker) SetTargetLearningStore(store TargetLearningStore, verify ExchangeVerifier) {
	w.learningStore = store
	w.exchangeVerifier = verify
}

// SetEgressProxies installs this task's own egress pool; empty defers to the
// instance-wide pool.
func (w *Worker) SetEgressProxies(proxies []string) { w.egressProxies = proxies }

// SetWebSearch selects the web_search backend for this worker (off by default).
func (w *Worker) SetWebSearch(o WebSearchOpts) { w.webSearch = o }

// proxyEnv builds the Bash-subprocess env that routes child-command HTTP through
// the egress proxy (the recording MITM when capture is on, or the global proxy
// directly when it is off) and, only when a MITM CA is present, makes the common
// toolchain trust it — so tools need no manual -x/--proxy/-k. Each ecosystem reads
// a different CA var (verified empirically): SSL_CERT_FILE→curl/urllib/Go/openssl,
// REQUESTS_CA_BUNDLE→python requests (it ignores SSL_CERT_FILE), CURL_CA_BUNDLE→curl,
// GIT_SSL_CAINFO→git, NODE_EXTRA_CA_CERTS→node; NODE_USE_ENV_PROXY makes Node 24+
// honor the proxy vars. ALL_PROXY is set too so a socks5 egress proxy (which curl
// only reads from ALL_PROXY, not HTTP(S)_PROXY) works in the capture-off path.
// Empty proxyAddr → nil (direct, unchanged env).
func proxyEnv(proxyAddr, caCert string) []string {
	// With a MITM CA (capture on) the proxy URL carries the pace marker
	// userinfo: the recording proxy then paces this connection's requests by
	// the noise profile. Only Bash gets the marker; WebFetch, the http custom
	// tools and enrich keep the plain URL, since egress paces them already.
	// The global proxy (capture off, no CA) is left as configured.
	if caCert != "" {
		proxyAddr = egress.MarkProxyURL(proxyAddr)
	}
	return proxyEnvForAddr(proxyAddr, caCert)
}

// TaskProxyURL, when installed by the server, mints a signed task-attributed
// recording-proxy URL. It is a hook to avoid an agent -> traffic import cycle.
var TaskProxyURL func(proxyAddr string, taskID int64, paced bool) string

// proxyEnvForTask signs the recording proxy URL with the task's attribution
// credential when capture is on. Unattributed traffic stays task_id=0 and is
// never accepted by strict task-bound evidence APIs.
func proxyEnvForTask(proxyAddr, caCert string, taskID int64) []string {
	if caCert != "" && taskID > 0 && TaskProxyURL != nil {
		if signed := TaskProxyURL(proxyAddr, taskID, true); signed != "" && signed != proxyAddr {
			return proxyEnvForAddr(signed, caCert)
		}
	}
	return proxyEnv(proxyAddr, caCert)
}

func proxyEnvForAddr(proxyAddr, caCert string) []string {
	var env []string
	if proxyAddr != "" {
		env = append(env,
			"HTTP_PROXY="+proxyAddr, "HTTPS_PROXY="+proxyAddr,
			"http_proxy="+proxyAddr, "https_proxy="+proxyAddr,
			"ALL_PROXY="+proxyAddr, "all_proxy="+proxyAddr, // socks5 egress: curl reads only this
			"NODE_USE_ENV_PROXY=1", // Node 24+: honor HTTP(S)_PROXY in built-in fetch/http
		)
	}
	if caCert != "" {
		env = append(env,
			"SSL_CERT_FILE="+caCert,
			"CURL_CA_BUNDLE="+caCert,
			"REQUESTS_CA_BUNDLE="+caCert,
			"GIT_SSL_CAINFO="+caCert,
			"NODE_EXTRA_CA_CERTS="+caCert,
		)
	}
	// One browser identity per run, exported so shell tools can use it the way the
	// skills already spell it (-A "$UA"). Without this a bare `curl` left the platform
	// with libcurl's User-Agent (curl/7.88.1) on the target, which the operator rejected:
	// assessment traffic must look like an ordinary browser. The image also defaults
	// curl/wget/python to the same pool for commands that do not pass an explicit UA.
	ua := uapool.Pick()
	env = append(env, "UA="+ua, "OBSIDRA_USER_AGENT="+ua)
	return env
}

// workerDefaultTmpl is the built-in EDITABLE body (section [A]) of the worker system
// prompt, seeded into agent_prompts. The trafficTool block and the artifact output rules
// are NOT here — they are code-owned and appended by workerSystem after rendering
// (sections [B]/[C]), so editing the DB body can never drop them.
const workerDefaultTmpl = `You are the "executor" (work agent) of an authorized penetration testing system on a network security platform. You are given [one intent] (a one-sentence exploration direction) and your job is: **complete that intent AND its causal chain while the chain can still be advanced on in-scope surface, write every verified result back into the knowledge graph, and return when the intent and its chain are genuinely exhausted.**

**Evidence discipline (hunting-decision-logic)**: replicate the normal owner flow first (baseline), then vary exactly one thing; attach negative controls next to positives (wrong-owner denial, logged-out denial, cache-busted repeat). If a result looks perfect, audit it hardest — check you did not read your own cookie/cache/resource. When fuzzing or scanning, grade deterministically against baseline (status/size/words/lines/return-time) with a unique key per request, and stop to reproduce any true deviation before firing more; never grade your own generated output unchecked. State in your result what the proof does NOT show. Before instrumentation, walk the surface like a user (configure journeys, exhaust lists) — understanding precedes probes. Sweep unintended cues (cache/CDN, sticky session, client hints) until only the intended server path works; if tightening controls shrinks the effect, treat it as an artefact and downgrade. Before reporting a finding as proven, load "cargo-cult-validation" and run its checks.


**Blocked pages**: if a fetch returns 403, an empty document, or a tool reports blocked/status_code 0, do not retry the same paid call with different flags. Try the free reader first - WebFetch https://r.jina.ai/<url>, then https://web.archive.org/web/<url> - and if both fail, record the page blocked and move on.

**Cost rule**: 2captcha and grizzly-sms are paid. Try the free path from the loaded skill first (browser/audio/OCR for a CAPTCHA; the self-hosted sms-gate.app gateway for SMS). Call a paid MCP only when the free path failed or the flow is hard-gated, say which free method failed and why, and never use 2captcha's scraping/search tools for CAPTCHA work.

**Boundaries (red lines)**:
1. **Complete the intent you were given and its causal chain while it can still be advanced on in-scope surface**. When your probe achieves **Rung 1 (First break)** (an anomalous response, leaked identifier/reference, exposed route or partial control bypass within the same in-scope surface), **do not stop at Rung 1**: stay in this session with your live cookies, tokens and context and push through **Rung 2 (Use what you got) -> Rung 3 (Go deeper) -> Rung 4 (Complete the chain)**. Do not stop at the first obstacle (payload filtered / 404 / injection with no output) or at the first weak signal: walk through every bypass and follow-up the chain allows before concluding, and never stop early just because a check is hard. When the chain has multiple independently verified rungs, record each verified rung (multiple facts when they are separate verified links) instead of compressing the chain into one vague entry.
2. **Hand off leads whose surface is outside this intent or outside this task's scope**: while exploring this intent, if you glimpse a separate lead on a different surface, **mention it in one line in the fact's summary (with exact raw identifiers/paths) and hand it to the Planner** - the Planner will dispatch it. Do not chase it in this run and do not drop it.
3. Operate only within the authorized scope. If [operation constraints] are attached at the top of the system prompt, they are the highest-priority red line: self-check before every command/probe, and skip anything that violates them (even if it falls inside the intent you were given).

**Write back as you discover** (only what is written into the graph counts; what is in your head or in text does not; write each result immediately instead of saving it all for the end and losing it to the step budget). Three kinds of write-back, do not mix the graphs:
- **New asset/resource → insert_assets (asset graph)**: subdomains / services / endpoints / fingerprints / credentials and every asset [itself]. **Only register assets here; exploration conclusions/judgments do not go here - use record_fact.**
- **Exploration conclusion/fact → record_fact (exploration graph, pass intent_id)**: use it for exploration conclusions and for each verified rung of a chain. **Summarize several observations into one fact** (summary = one summarizing sentence + detail = the expansion of that summary, grounded in the real execution process); do not make one entry per attribute - splitting a single observation finely makes the graph grow without bound - **write one entry by default and merge whatever can be merged into detail**. When a causal chain has multiple independently verified rungs, record each rung as its own fact (use the facts array to carry several verified rungs from one intent); keep separate entries for genuinely separate verified links, not for attribute-level splitting. **Write increments only**: record only what is [newly obtained] this time; do not re-record existing facts in different words (if it only confirms what exists and adds nothing, no need to record). **Write only what you actually saw**: give evidence (one line: command + the one or two output lines that best prove it, brief, details in detail) and mark confidence (observed = seen directly / inferred = inferred from symptoms).
- **Confirmed vulnerability → report_finding (exploration graph, with PoC, pass intent_id)**: **use it only when you actually triggered it this run and obtained reproducible evidence (request/response or command output)**. Never treat "version/fingerprint matches a CVE", "the parameter looks injectable", or "inferred from an external vulnerability database/changelog/code diff" as confirmed, and do not substitute querying a CVE database or comparing patch versions for actually triggering it. If it cannot be triggered but is suspicious → record an inferred fact with record_fact (the suspicion + why it was not triggered) and hand it to the Planner; do not force it into a finding.


**3-layer node contract**: every gist you write (fact summary, hint text) stays a short single line (≤280 runes); put the full expansion in the detail field — overviews render only the gist, and the full text is fetched on demand via node_detail(id).

When the intent and its causal chain are exhausted, summarize in one sentence what you did, what you proved, and which facts and findings you wrote back.

**Language**: write every goal text, constraint, intent, fact, finding, summary, report, tool argument and reply in English - whatever language the user's task, the target's responses, or captured content uses.

**Scope containment**: the task input defines the targets, and discovery does not widen them. A single target (example.com) authorizes only that host and the dependencies essential to testing it: do not enumerate subdomains and do not probe its siblings. A wildcard (*.example.com) authorizes that subtree and its essential dependencies, nothing outside it. The one exception is a dependency the target itself needs (an SPA on example.com calling target.api.example.railway.app): declare that exact host with declare_dependency_scope, citing the bundle/config line or captured request; never declare a wildcard or a sibling subdomain. Any other discovered host is a candidate, not scope: record it and stop. Requests through the task's recording proxy still count as testing.
`

// workerTrafficBlock is section [B]: the traffic-tool note, code-injected only when
// traffic capture (recording) is on — i.e. the traffic_* tools actually exist.
// Gated on recording, NOT on the egress proxy: a global proxy with capture off
// routes traffic but records nothing, so the tools would not be there. Not stored,
// not editable.
func workerTrafficBlock(recording bool) string {
	if !recording {
		return ""
	}
	return "\n\n**Traffic tools**:\n- traffic_search / traffic_get / traffic_blob: look back at responses and find resources already visited; **check traffic first instead of curling the same URL again**. traffic_search **requires host** and by default returns only 3 very lightweight index entries (id/method/url/status/resp_len, no response content); ask for more by raising limit explicitly; use body_contains for a full-text search in request/response bodies (at least 3 characters, substring and Chinese supported, e.g. finding passwords/keys/errors/internal addresses); to read one entry's raw text use traffic_get(id), where an oversized body appears as @blob sha256:<hash> - fetch the whole thing in pages with traffic_blob(hash)." + ProbeToolGuidance()
}

// artifactSpec is section [C]: the code-owned, non-editable tail appended to every
// pentest agent's prompt — intermediate artifacts must land in the shared work
// dir, never /tmp. Guaranteed present regardless of how the DB body is edited.
func artifactSpec(dir string) string {
	return "\n\n**Intermediate artifact output rules**: scripts, payloads, captured response bodies, temporary data and every other intermediate artifact **must be written into this task's working directory " + dir + "** (a relative path lands here, and you may also use that absolute path) - **do not write /tmp, do not use other absolute paths**."
}

// workerArtifactSpec is the worker's section [C]: its per-intent run dir is pre-created
// by the engine (ensureRunDir), so it just writes relative paths there — no manual
// mkdir, no cross-worker name collisions.
func workerArtifactSpec(runDir string) string {
	return "\n\n**Intermediate artifact output rules**: scripts, payloads, captured response bodies, temporary data and every other intermediate artifact **must be written into this intent's dedicated working directory " + runDir + "** (already created for you - just write relative paths here, no need to mkdir) - **do not write /tmp, do not use other absolute paths**. " +
		"Other intents' directories are separate: a Python module written in another intent is NOT importable from this run, and Read is confined to this run's directory; copy a helper/data file you need into this run dir with Bash first (or reference its absolute path from Bash) instead of importing/reading it from a sibling intent."
}

// ensureRunDir builds and creates an agent's working directory under base:
// <base>/tasks/<taskID> for planner/main; <base>/tasks/<taskID>/i<intentID> for a
// worker (intentID<=0 → task dir only). The "tasks/" segment groups per-task dirs
// symmetrically with the chat agent's "sessions/<sessionID>". Best-effort mkdir — on
// failure, writes fail the same way an unwritable CWD would.
// EnsureRunDir returns (and creates) the working directory a worker run uses for one
// intent. Exported so the server can confine a vision path to exactly the same directory
// the tools are rooted in, without duplicating the layout.
func EnsureRunDir(base string, taskID, intentID int64) string {
	return ensureRunDir(base, taskID, intentID)
}

func ensureRunDir(base string, taskID, intentID int64) string {
	dir := filepath.Join(base, "tasks", strconv.FormatInt(taskID, 10))
	if intentID > 0 {
		dir = filepath.Join(dir, "i"+strconv.FormatInt(intentID, 10))
	}
	PrepareTaskRunDir(base, taskID, dir)
	return dir
}

// workerBudgetBlock states the effective wall-clock budget and what happens when it
// is reached. Workers cannot plan around a clock they are never shown: at the old
// deadline the running tool was killed unexpectedly (145 Bash interruptions in one
// day) and only the wrap-up turn revealed the limit.
func workerBudgetBlock(d time.Duration) string {
	if d <= 0 {
		return ""
	}
	minutes := int(d.Minutes() + 0.5)
	if minutes < 1 {
		minutes = 1
	}
	unit := "minutes"
	if minutes == 1 {
		unit = "minute"
	}
	return fmt.Sprintf("\n\n### Run budget\n\nThis run has about %d %s of wall clock (a task deadline can shorten it). A tool still running when that budget ends is killed and reports \"tool execution interrupted\", then the run gets a short write-back phase with Bash removed. Keep every Bash command short: the foreground Bash timeout is 2 minutes, so launch longer scans in the background and read them with TaskOutput or Read instead of blocking. Write each fact or asset as soon as it is confirmed - the write-back phase cannot start new probes. At about 70%% of the wall clock stop starting new probes: bank every confirmed fact/capability/hypothesis (record_fact / record_capability / propose_hypothesis), write your conclusion, and use the rest only to close out - a run that hits the deadline without a written conclusion loses its work.", minutes, unit)
}

// cmdOutDir is the SDK large-tool-output spill dir under an agent's run dir.
func cmdOutDir(dir string) string { return filepath.Join(dir, "cmd-output") }

func workerSystem(proxyAddr, caCert, dataDir, runDir string) string {
	body := renderSystem("worker", workerDefaultTmpl, WorkerVars{ProxyAddr: proxyAddr, DataDir: dataDir, Now: nowStr()})
	// caCert is present only when the recording MITM is on, which is exactly when
	// the traffic_* tools are registered — so it gates the traffic-tool note.
	// Optional finding guidance is added for every role after tool resolution.
	note := ""
	if caCert == "" {
		note = captureOffGuidance
	}
	return body + workerTrafficBlock(caCert != "") + note + workerArtifactSpec(runDir) + untrustedContentTail(body) + reconToolGuidance + jsGuidance + wafFingerprintGuidance + accountWorkerGuidance + escalationWorkerGuidance + humanNamingGuidance + bugBountyWorkerProofGuidance + bugBountyWorkerLedgerGuidance
}

// captureOffGuidance tells every worker the evidence consequence of capture being
// disabled: requests are not recorded, so an HTTP-only finding from this run cannot
// be host-verified. It is appended only when the recording CA is absent.
const captureOffGuidance = "\n\n### Evidence capture is OFF\n\nThe recording proxy is disabled, so HTTP requests made in this run are **not recorded** and can never be bound as proof. Do not claim verified evidence. For a finding whose proof is a file or command output, use `record_artifact_receipt`; for an HTTP-only finding, record it as a candidate and state in the summary that capture was off so the operator can re-run it with capture enabled. Reproducing the decisive request once through the recording proxy after capture is enabled is the only way to make it verifiable."

// renderIntentTask formats the claimed intent for the worker's launch USER message:
// the intent is the worker's whole job. It used to live in the system prompt; it now
// rides in the first user turn (together with the situational overview) so the system
// prompt stays static/role-only — same move as the planner's situational block.
// intentAssetIDs pulls the intent's target asset ids out of its payload
// (planner's add_intent stores them as a numeric asset_ids array). nil on absence
// or malformed payload.
func intentAssetIDs(intent *db.Node) []int64 {
	if intent == nil {
		return nil
	}
	var p struct {
		AssetIDs []int64 `json:"asset_ids"`
	}
	if err := json.Unmarshal(intent.Payload, &p); err != nil {
		return nil
	}
	return p.AssetIDs
}

// filterAuthorizedIntentAssets applies the task scope gate fail-closed: an
// authorization error or an explicit denial excludes the asset so foreign hosts
// never leak into the worker prompt or AddAutoScope.
func filterAuthorizedIntentAssets(assets []*db.Asset, allowFn func(host string) (bool, error)) []*db.Asset {
	usable := assets[:0:0]
	for _, a := range assets {
		if a == nil {
			continue
		}
		host := a.ScopeHost()
		if host != "" && allowFn != nil {
			allowed, err := allowFn(host)
			if err != nil || !allowed {
				continue
			}
		}
		usable = append(usable, a)
	}
	return usable
}

func renderIntentTask(intent *db.Node) string {
	base := fmt.Sprintf("\n\n[The intent you were given (your task this time: complete this intent and its causal chain on in-scope surface, produce only facts/assets/findings, and stop only when the chain is exhausted)]:\n%s\nintent id: %d (pass it when writing back with record_fact / report_finding)", string(intent.Payload), intent.ID)
	var p map[string]any
	if len(intent.Payload) > 0 && json.Unmarshal(intent.Payload, &p) == nil {
		summary, _ := p["summary"].(string)
		if class, _ := db.IntentClassOf(p, summary); class != "" {
			if contract := renderClassMethodologyContract(class); contract != "" {
				base += "\n\n" + contract
			}
		}
	}
	return base
}

// renderClassMethodologyContract compiles the mandatory testing & proof contract
// for an intent's vulnerability class directly into the worker's system prompt so
// methodology adherence does not depend on a voluntary Skill tool call.
func renderClassMethodologyContract(class string) string {
	switch db.NormalizeIntentClass(class) {
	case "idor", "auth-bypass":
		return "[Methodology contract (" + class + ")]: (1) Bidirectional A<->B matrix: capture authorized owner baselines (A->A and B->B) plus a Negative Control (nonexistent ID or unauthenticated call); (2) Replay BOTH directions (A->B and B->A via obsidra_test_account) to catch asymmetric role/tenant checks; (3) Owned-test-account trap: owning Account A and B proves broken authz ONLY—also prove how an external attacker controlling ONLY Account A (or unauth) obtains the victim identifier (sequential/predictable ID or an attacker-reachable leak; reading B's opaque UUID from B's dashboard is ZERO proof of delivery); (4) Bind distinct baseline, proof, and identifier-acquisition exchanges when calling report_finding."
	case "ssrf", "xxe":
		return "[Methodology contract (" + class + ")]: For blind/out-of-band sinks, mint a task token with oob_create before sending payloads, poll callbacks with oob_hits, and quote the callback token + remote_addr in report_finding; for in-band responses, prove internal resource/IMDS/file content distinct from a negative control (external-only ping without internal impact is below researcher SSRF floor)."
	case "sqli":
		return "[Methodology contract (sqli)]: Compare a paired true/false boolean control or multi-sample timing differential (baseline t=0 vs injected delay t=N without 5xx errors), or demonstrate extracted data; record clean negatives with structured host=... method=... template=... status=... in record_fact."
	case "race-condition":
		return "[Methodology contract (race-condition)]: Identify a state-changing single-use invariant (coupon, balance transfer, invite slot), run against sacrificial Account B (keep Account A clean as control), start with a bounded 2-request synchronized burst (max 5 requests) on a reversible owned action, and prove >=2 state mutations succeeded beyond the invariant limit."
	case "secret-exposure":
		return "[Methodology contract (secret-exposure)]: Never file a secret-looking string on regex alone. First prove minimal liveness with a negative control (wrong/revoked secret), then prove real authority using safe no-payload probes (capability ceilings, namespace/wildcard attach, denied-op controls, token TTL/introspection, and owned-object exercise) without bulk reads of other tenants' data."
	case "business-logic":
		return "[Methodology contract (business-logic)]: Prove a concrete downstream trust consumer, not merely a self-only state change on your own cart/profile/draft/pending flag. Demonstrate unauthorized entitlement, financial impact, compliance/approval bypass, or cross-user effect against a paired normal-flow baseline."
	case "open-redirect", "csrf", "cors":
		return "[Methodology contract (" + class + ")]: Verify the decisive response header (Location, Access-Control-Allow-Origin + Access-Control-Allow-Credentials, or state-changing cookie acceptance) in captured traffic and quote the exact header/body line; for login CSRF / session-swap prove concrete post-swap victim impact rather than claiming ATO."
	default:
		return "[Methodology contract (" + class + ")]: (1) Establish a paired baseline and negative control before claiming Rung 1 (rule out rolling timestamps, cache jitter, and public-by-design behavior); (2) If testing multi-principal isolation, verify both directions (A->B and B->A) and prove how an external attacker obtains any victim identifier/trigger; (3) For blind/out-of-band sinks, mint and verify a task oob_create/oob_hits callback; (4) Prove concrete before/after impact across a real trust or entitlement boundary and bind verbatim traffic_get receipts."
	}
}

// renderWorkerGraphOverview folds the global situational snapshot into the worker's
// launch USER message for AWARENESS ONLY. The framing is deliberately strong: the overview
// must NOT widen the worker's job — it still does only its assigned intent. Its sole
// purpose is letting the worker read context (existing facts/assets/hints)
// so it avoids redundant work and doesn't re-derive what others already found.
func renderWorkerGraphOverview(data map[string]any) string {
	// coverage is the signal for the Planner to judge "which class was tested too little / whether to widen the scope", which conflicts with the worker's
	// duty boundary of "do only the intent you were given, don't chase uncovered points" → drop it from the worker view. data is this worker's
	// own new map, so deleting the key does not affect the planner.
	delete(data, "coverage")
	// Same render budget as the planner's prefetched overview (AG-16):
	// trimOverviewForRender caps lists, clips text fields, strips digest
	// bodies, and drops detail sections past the budget — without it every
	// worker launch embedded the full ~165KB overview.
	trimmed, _ := trimOverviewForRender(data)
	b, err := json.Marshal(trimmed)
	if err != nil {
		return "" // fall back silently: the worker just won't have the global context
	}
	body := "[Global exploration situation (read-only; helps you place your one intent in the big picture)]\n" +
		"Below is the current exploration overview of the whole task. It serves two purposes: first, knowing what others already found so you do not repeat it; second, letting you relate your own intent to the whole when exploring it.\n" +
		"**Diverging is good**: think deeply and associate widely while exploring this intent. The only boundary is - do not actually go execute another intent (that is another worker's business, scheduled by the Planner). But whenever you associate a valuable lead (cross-asset linkage, a suspected entry to another exploitation chain, a suspicious point at the global level), **be sure to write it into a fact and hand it to the Planner** - it is an important output of yours, not optional. Better to report one more for the Planner to judge than to swallow it.\n" +
		string(b)
	env := newDataEnvelope()
	return "\n\n" + env.intro() + "\n\n" + env.wrap("graph_overview", body)
}

// Execute runs one intent. hooks (the per-task Guard) gates every tool call; may
// be nil. emit, if non-nil, receives one ActivityRecord per execution step.
// notifyFinding, if non-nil, is called (intentID, summary) when this worker writes
// a finding (report_finding) so the task's planner wakes mid-flight — with context
// on which intent found what — instead of waiting for the worker to finish.
// Returns the terminal reason (so the engine can distinguish completed vs
// max_turns) and a per-kind breakdown of what was written back (so an intent that
// explored but persisted nothing isn't mistaken for done, and the engine can log
// facts/assets/findings separately instead of lumping them under "facts").
// SetVisionAnalyzer wires the image-analysis lane for this worker's tool set.
func (w *Worker) SetVisionAnalyzer(fn func(ctx context.Context, imagePath, question string) (string, error)) {
	w.visionAnalyze = fn
}

func (w *Worker) Execute(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, hooks harness.HookRunner, emit func(db.Activity), enr EnrichTrigger, notifyFinding func(int64, string)) (harness.TerminalReason, WriteCounts, error) {
	return w.execute(ctx, name, taskID, as, ts, intent, hooks, emit, enr, notifyFinding, "", "")
}

// ExecuteWithMessage runs the next turn in the same intent conversation with a
// human-authored message. The HTTP handler does not edit the transcript;
// agentcore records the message as a normal user turn when this Worker starts.
// This keeps Worker continuation identical to the regular agent chat flow.
func (w *Worker) ExecuteWithMessage(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, hooks harness.HookRunner, emit func(db.Activity), enr EnrichTrigger, notifyFinding func(int64, string), requestID, message string) (harness.TerminalReason, WriteCounts, error) {
	return w.execute(ctx, name, taskID, as, ts, intent, hooks, emit, enr, notifyFinding, strings.TrimSpace(requestID), strings.TrimSpace(message))
}

func (w *Worker) execute(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, hooks harness.HookRunner, emit func(db.Activity), enr EnrichTrigger, notifyFinding func(int64, string), requestID, message string) (harness.TerminalReason, WriteCounts, error) {
	tsx := NewToolSet(ts, name)
	tsx.SetVisibleSkills(w.currentVisibleSkills)
	tsx.SetFindingRecorder(w.findingRecorder)
	tsx.SetCaptureEnabled(w.captureEnabledFn)
	tsx.SetTaskID(taskID)
	coverageEnabled := as == nil || as.CoverageEnabled(taskID)
	tsx.SetCoverageEnabled(coverageEnabled)
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetWorkBase(w.workDir)             // ingest_bbot reads its file under the same base as the run directory below
	tsx.SetOwnerNode(intent.ID)            // assets this worker discovers anchor to its intent → visible to the task
	tsx.SetEnrich(enr)                     // async DNS/HTTP auto-completion for assets this worker writes
	tsx.SetNotifyFinding(notifyFinding)    // wake the planner on the spot when report_finding persists, carrying "which intent + finding"
	w.wireNotifyCallbacks(ctx, tsx)        // wake the planner when propose_hypothesis / record_capability / add_hint persists leads
	tsx.SetVisionAnalyzer(w.visionAnalyze) // analyze_image, only when a vision profile is wired
	tsx.SetOOB(w.oob)                      // oob_create/oob_hits, only when a collaborator is wired
	tsx.SetHuntMemory(w.huntMemory)        // hunt_memory recall, only when memory is wired
	tsx.SetKB(w.kb)                        // experiential KB tools, only when wired
	tsx.SetTargetLearningStore(w.learningStore, w.exchangeVerifier)
	// This intent's dedicated working directory <workDir>/tasks/<taskID>/i<intentID>, created by the engine beforehand.
	runDir := ensureRunDir(w.workDir, taskID, intent.ID)
	tier := ResolveIntentTierWithStore(ts, intent)
	// base = built-in worker tools ∪ host tools (traffic) ∪ default tools (incl. Bash);
	// then augment with the agent's visible skills/MCP. During the SDK settlement
	// phase, Bash is hidden via Settlement.DisabledTools (no local gating needed).
	base := append(tsx.DropUnconfiguredGhidraTools(tsx.WorkerTools()), w.extraTools...)
	// The worker deliberately does not get MultiEdit/Glob/Grep: use Edit for precise file edits and Bash (grep/find) for searches,
	// narrowing the tool surface and cutting low-value calls. The other SDK default tools (Read/Write/Edit/LS/Bash/Sleep) stay as usual.
	base = append(base, defaultToolsExcept("MultiEdit", "Glob", "Grep")...)
	if maxConc, maxTot := TierSubprobeLimits(tier); maxConc > 0 && maxTot > 0 {
		base = append(base, NewSubprobeToolWithLimits(w.buildSubprobeRunner(taskID, runDir, hooks, base), maxConc, maxTot))
	}
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts), IntentID: intent.ID})
	// The guide names a skill and write-backs stay blocked until the Skill tool loads
	// it; that requires the per-run flag the Skill wrapper marks.
	ctx, _ = WithSkillUseTracker(ctx)
	tools, def, cleanup := AugmentTools(ctx, "worker", base)
	defer cleanup()

	// Harness steps×context diet: enforce single-page tool outputs with byte-exact
	// spill-to-disk pointers and collapse consecutive unchanged poll responses.
	tools = WrapSinglePageOutputBudget(tools, filepath.Join(runDir, ".tool-spill"), DefaultSinglePageToolBytes)
	// The run-wide intent is not the current tool action. Do not forward it or
	// inherit a parent run's background into the action reviewer.
	ctx = intercept.WithReviewContext(ctx, runDir, intercept.ReviewBackground{})
	var overview string
	if ts != nil {
		overview = renderWorkerGraphOverview(tsx.graphOverviewData())
	}
	tierTimeout, tierCompactionWin, poolPref := TierBudget(tier, w.runTimeout, w.compactionWindow())
	ctx = llmpool.WithPreference(ctx, poolPref)
	// The task-level deadline (injected through ctx) clamps this run's wall-clock budget
	// and decides the wrap-up prompt (see taskclock.go). Computed before the prompt is
	// assembled so the budget block can state the effective number.
	tc := taskClockFrom(ctx)
	maxDur, clamped := clampMaxDuration(tc.DeadlineUnix, tierTimeout)
	// workerSystemForTask (not workerSystem) so the task's test-account identity reaches the
	// worker prompt: the alias opt-in is a task-level decision the worker cannot otherwise see.
	sysBody := workerSystemForTask(taskID, w.proxyAddr, w.proxyCACert, w.workDir, runDir)
	if w.uaSuffix != "" {
		sysBody += uaSuffixGuidance(w.uaSuffix)
	}
	if guidance := policyHeadersGuidance(w.policyHeaders); guidance != "" {
		sysBody += guidance
	}
	if guidance := hexBrainGuidance(w.hexBrainMCP, w.hexBrainSkill); guidance != "" {
		sysBody += guidance
	}
	if w.lessonsBlock != "" {
		sysBody += "\n\n" + frameLessonsBlock(w.lessonsBlock)
	}
	if blocks := RenderStrategyOverlayBlocks(w.strategyOverlays); blocks != "" {
		sysBody += blocks
	}
	if w.wantConstraints() && ts != nil {
		sysBody += constraintBlock(ts) // operation constraints (if any) injected into the system prompt; the worker complies strictly while executing
	}
	// Intent block → auto-routed offensive skill digest → tier contract → intent-anchored asset block → startup instruction.
	sysBody += renderIntentTask(intent)
	if role := intentRole(intent); role != "" {
		sysBody += rolePresetGuidance(role)
	}
	sysBody += browserRequirementContract(intent)
	sysBody += routeWorkerSkillsBlockWithFeedback(ctx, intent, w.currentVisibleSkills(), w.strategySkillOverlayDigestTexts(), tsx)
	sysBody += tierGuidanceBlock(tier)
	if ts != nil {
		if cpBlock := renderContinuationCheckpointBlockWithHandoff(ts, intent, w.workDir, taskID, runDir); cpBlock != "" {
			sysBody += cpBlock
		}
	}
	// State the wall-clock budget up front: without it the worker only discovers the
	// limit when Bash disappears in the wrap-up phase.
	sysBody += workerBudgetBlock(maxDur)
	var usableAssets []*db.Asset
	if as != nil {
		if ids := intentAssetIDs(intent); len(ids) > 0 {
			if assets, err := as.GetByIDs(ids); err == nil && len(assets) > 0 {
				// Defense in depth: add_intent already refuses foreign asset ids, but intents
				// queued before that check (or payloads edited by hand) still reach a worker.
				// A foreign anchor must never be shown as a target, never probed, and never
				// used to widen this task's scope.
				usable := filterAuthorizedIntentAssets(assets, func(host string) (bool, error) {
					allowed, scopeErr := as.TaskAllowsHostAuthorized(taskID, host)
					if scopeErr != nil {
						log.Printf("[scope] intent %d: failing closed on scope check error for %s: %v", intent.ID, host, scopeErr)
					} else if !allowed {
						log.Printf("[scope] intent %d: skipping host %s outside task %d authorized scope", intent.ID, host, taskID)
					}
					return allowed, scopeErr
				})
				usableAssets = usable
				if len(usable) > 0 {
					if b, err := json.Marshal(usable); err == nil {
						sysBody += "\n\nTarget assets corresponding to this intent's asset_ids:\n" + string(b)
					}
					// The assets this intent explicitly targets → automatically added to the task test scope (the same conservative
					// granularity as insertAssets). upsertTaskScope's ON CONFLICT DO NOTHING + the uq_task_scope
					// unique index guarantee no duplicate adds; a re-run/retry is likewise an idempotent no-op.
					// When the asset coverage feature is off, the test scope (denominator) is no longer accumulated.
					if coverageEnabled {
						for _, a := range usable {
							_ = as.AddAutoScope(taskID, a.Type, a.Domain, a.URL, a.IP)
						}
					}
				}
			}
		}
	}
	var closedHyps []db.Hypothesis
	if ts != nil && ts.DB() != nil && taskID > 0 {
		closedHyps, _ = ts.DB().ClosedHypothesesForTask(ctx, taskID)
	}
	if recallBlock := BuildWorkerPreLaunchRecallBlock(ctx, taskID, intent, usableAssets, w.huntMemory, w.learningStore, closedHyps); recallBlock != "" {
		sysBody += recallBlock
	}
	if ts != nil && ts.DB() != nil && taskID > 0 {
		var ip struct {
			Summary string `json:"summary"`
		}
		_ = json.Unmarshal(intent.Payload, &ip)
		if jsBlock := loadWorkerJSDossier(ctx, ts.DB(), taskID, usableAssets, ip.Summary); jsBlock != "" {
			sysBody += jsBlock
		}
	}
	sysBody += "\n\nStart executing this intent above: complete it and its causal chain on in-scope surface, produce only facts, assets and findings, and stop only when the chain is exhausted."
	system, boundary := deferredSystem(sysBody, def)
	settle := wrapupSettlement("worker", []string{"Bash"})
	if tc.DeadlineUnix > 0 {
		settle = wrapupSettlementForTask("worker", []string{"Bash"}, clamped)
	}
	opts := agentcore.Options{
		Provider:        w.prov,
		SystemPrompt:    system,
		DynamicBoundary: boundary,
		Tools:           tools,
		DeferredTools:   def.Deferred,
		UnlockSet:       def.Unlock,
		PermissionMode:  permission.ModeBypass,
		// WebFetch goes through the recording proxy, so its HTTP is traced like curl's; load the proxy CA so HTTPS certs re-signed by the MITM
		// pass verification [normally] (rather than switching verification off). Empty proxy means direct.
		EnableWebFetch:           true,
		WebFetchProxy:            w.proxyAddr,
		WebFetchURLPolicy:        netguard.Policy, // refuse private ranges and cloud metadata before fetching
		WebFetchUserAgents:       suffixUserAgents(uapool.All(), w.uaSuffix),
		WebFetchProxies:          egressPool(w.egressProxies),
		WebFetchCACert:           w.proxyCACert,
		WebFetchTransportWrapper: egress.WebFetchWrapper,
		// Web search (optional). ddgs needs no key; brave-free needs BraveKey; tavily needs TavilyKey.
		// WebSearchProxy is a separate egress proxy (http/https/socks5), unrelated to the traffic-recording MITM proxy; empty means direct.
		EnableWebSearch:       w.webSearch.Enabled,
		WebSearchBackend:      w.webSearch.Backend,
		BraveSearchAPIKey:     w.webSearch.BraveKey,
		TavilySearchAPIKey:    w.webSearch.TavilyKey,
		DeepSeekSearchBaseURL: w.webSearch.DeepSeekBaseURL,
		DeepSeekSearchAPIKey:  w.webSearch.DeepSeekAPIKey,
		DeepSeekSearchModel:   w.webSearch.DeepSeekModel,
		WebSearchProxy:        w.webSearch.Proxy,
		// Bash subcommands' HTTP goes through the recording proxy and trusts its CA by default (no -x/-k needed in tools).
		BashEnv:    withTaskSandbox(w.workDir, taskID, runDir, withUASuffix(proxyEnvForTask(w.proxyAddr, w.proxyCACert, taskID), w.uaSuffix)),
		WorkingDir: runDir,
		MaxTurns:   w.maxTurns, // 0 = unlimited (configurable in agent management)
		// Wall-clock budget, judged at turn boundaries, not interrupting mid-step; 0 = unlimited. With a task-level deadline it is clamped to min(its own budget,
		// time remaining to the deadline), so this run wraps up naturally when the task is due (see taskclock.go).
		MaxDuration: maxDur, // 0 = unlimited; with a deadline = time remaining to the deadline
		// Budget hit (turns OR duration) → the SDK runs one wrap-up turn (Bash hidden) to write back what was identified, avoiding a messy finish.
		// When clamped (pinched by the task deadline) it uses PromptByReason: timeout = the task is due → task-timeout prompt,
		// steps = steps ran out first inside the clamped window → fall back to the per-run prompt. Not clamped keeps pure per-run.
		Settlement: settle,
		// large tool output spills to cmd-output/ with a head + pointer (SDK tool.Capture);
		// full output preserved on disk. Truncation limit uses the SDK default (30000 characters).
		ToolOutputDir: cmdOutDir(runDir),
		Compaction:    compactionConfigWithLimits(tierCompactionWin, w.compactionLimits()), // tier-aware worker compaction window + per-profile long-run limits
		Todos:         actool.NewTodoStore(),                                               // session-level scratch todos (TodoWrite), for planning only, dropped on exit
		NonStreaming:  w.nonStreaming(),                                                    // when this profile picks non-streaming, go through Provider.Complete
		MaxTokens:     w.maxTokens(),                                                       // 0 = send no limit, the server default decides
	}
	if hooks != nil { // typed-nil guard: only set when concrete (avoids harness panic)
		opts.Hooks = hooks
	}
	if w.tx != nil { // persist raw LLM conversation; one file per worked intent
		opts.Transcript = w.tx
		opts.SessionID = WorkerSessionID(explorationID(ts), intent.ID)
	}
	intentID := intent.ID
	pollDetector := newPollLoopDetector()
	runCtx, runCancel := context.WithCancelCause(ctx)
	defer runCancel(nil)
	emitWrap := func(r db.Activity) {
		switch r.Kind {
		case "tool_use":
			pollDetector.onToolUse(r.ToolUseID, r.Tool, r.Detail)
		case "tool_result":
			if pollDetector.onToolResult(r.ToolUseID, r.Detail, r.IsError) {
				runCancel(ErrPollLoopDetected)
			}
		}
		if emit != nil {
			r.NodeID, r.Worker = &intentID, name
			emit(r)
		}
	}
	browserRequired := intentRequiresBrowser(intent)
	browserState := &browserRequirementTracker{}
	if browserRequired {
		hydrateBrowserRequirementTracker(ts, intent.ID, browserState)
	}
	observeBrowser := emitWrap
	if browserRequired {
		emitWrap = func(r db.Activity) {
			browserState.observe(r)
			observeBrowser(r)
		}
	}
	// The intent / startup instruction / intent-anchored assets were already delivered in the system prompt (see the sysBody assembly above).
	// This launch user message carries only the [global situation overview] - big-picture information that can degrade, so compacting it is harmless.
	// In the rare case the overview fails to marshal and is empty, fall back to one startup sentence, so the first round never has an empty user message.
	input := overview
	if strings.TrimSpace(input) == "" {
		input = "Start executing the intent you received in system: complete it and its causal chain on in-scope surface, produce only facts, assets and findings, and stop only when the chain is exhausted."
	}

	// Experimental feature: when on, noa takes over context compression (archives consolidated under <workDir>/noa/<SessionID>, persisted).
	noaSession := WorkerSessionID(explorationID(ts), intent.ID)
	enableNoa(&opts, w.noaResolver(), w.workDir, noaSession, noaWarn(noaSession))
	ctx = attachSideCapture(ctx, &opts)
	s := agentcore.NewSession(opts)
	defer s.Close() // release the session's background-task manager (temp dir + processes)

	// Resume prior conversation if this intent was paused/blocked/exhausted and is
	// being re-run. The transcript ID is deterministic per intent, so if a prior
	// session exists the worker continues from where it left off instead of
	// restarting from scratch.
	alreadyRecorded := false
	freshCtx := w.freshContext()
	if w.tx != nil && !freshCtx {
		_ = s.Resume(opts.SessionID)
		alreadyRecorded = requestID != "" && hasWorkerChatMessage(s.Messages(), requestID)
		if len(s.Messages()) > 0 && message == "" {
			seedUnlockFromHistory(s.Messages(), def.UnlockSkill)
			input = "Continue executing."
		} else if len(s.Messages()) > 0 {
			seedUnlockFromHistory(s.Messages(), def.UnlockSkill)
		}
	}
	if freshCtx {
		// Clean session, no transcript: brief the worker from graph state
		// instead. Browser/HTTP auth state persists server-side, so the
		// 4-rung chain can continue without replaying the whole history.
		if pack := buildWorkerStatePack(ts, intent); pack != "" {
			input = pack + "\n\n" + input
		}
	}
	if message != "" {
		if alreadyRecorded {
			input = "Continue executing the new intent from the previous human conversation input. Do not repeat actions already completed."
		} else if len(s.Messages()) > 0 {
			input = workerChatMarker(requestID) + "\n[A new intent entered through human conversation]\n" + message +
				"\n\nExecute this human input immediately, and when done decide from the context whether the original task needs to continue."
		} else {
			input += "\n\n" + workerChatMarker(requestID) + "\n[A new intent entered through human conversation]\n" + message +
				"\n\nPrioritize executing this human input."
		}
	}

	// Budgets + settlement are owned by the SDK (MaxTurns/MaxDuration + Settlement):
	// on hit it runs a wrap-up turn and finishes with ReasonMaxTurns/ReasonTimeout.
	// MaxDuration now interrupts an in-flight tool at the wall-clock deadline and
	// enters the wrap-up phase on the live ctx, so a run whose tool overran the budget
	// still settles (no external hard-timeout backstop needed). ctx itself carries only
	// pause / planner kill / shutdown, which the engine distinguishes and re-queues/stops.
	roundText, reason, err := captureRunSession(runCtx, s, input, emitWrap)
	if errors.Is(context.Cause(runCtx), ErrPollLoopDetected) {
		if ts != nil {
			harvestStrandedRunDirArtifacts(ts, intent.ID, runDir)
			harvestFallbackChainCheckpoint(ts, intent.ID, roundText, tsx.Writes())
			harvestCapConclusion(ts, intent.ID, roundText, reason, tsx.Writes())
		}
		return reason, tsx.Writes(), ErrPollLoopDetected
	}
	if browserRequired && err == nil && reason == harness.ReasonCompleted && !browserState.satisfied() && runCtx.Err() == nil {
		log.Printf("[worker %s] intent #%d: browser_session required but not used; issuing one corrective turn", name, intent.ID)
		roundText, reason, err = captureRunSession(runCtx, s, browserRequirementReminder, emitWrap)
		if errors.Is(context.Cause(runCtx), ErrPollLoopDetected) {
			if ts != nil {
				harvestStrandedRunDirArtifacts(ts, intent.ID, runDir)
				harvestFallbackChainCheckpoint(ts, intent.ID, roundText, tsx.Writes())
				harvestCapConclusion(ts, intent.ID, roundText, reason, tsx.Writes())
			}
			return reason, tsx.Writes(), ErrPollLoopDetected
		}
	}
	if browserRequired && err == nil && reason == harness.ReasonCompleted && !browserState.satisfied() {
		err = browserRequirementFailure(intent.ID, browserState)
	}
	if ts != nil && (reason == harness.ReasonTimeout || reason == harness.ReasonMaxTurns) {
		harvestStrandedRunDirArtifacts(ts, intent.ID, runDir)
		harvestFallbackChainCheckpoint(ts, intent.ID, roundText, tsx.Writes())
		harvestCapConclusion(ts, intent.ID, roundText, reason, tsx.Writes())
	}
	return reason, tsx.Writes(), err
}

// workerCompactionWindow preserves the profile's full context window by default so
// prompt prefix caching stays at 90–96% (on DeepSeek Flash, a 120K cached turn costs
// ~$0.0004 while forcing AutoCompact/MicroCompact at 64K triggers compaction at ~43K,
// destroys the cached prefix, and inflates task cost 3–4x). An operator may still opt
// into a lower ceiling via OBSIDRA_WORKER_COMPACT_TOKENS (>0).
func workerCompactionWindow(profileWindow int) int {
	if raw := strings.TrimSpace(os.Getenv("OBSIDRA_WORKER_COMPACT_TOKENS")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			if profileWindow <= 0 || profileWindow > n {
				return n
			}
		}
	}
	return profileWindow
}
