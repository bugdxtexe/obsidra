package agent

import (
	"context"
	"fmt"

	"obsidra-sdk/agentcore"
	"obsidra-sdk/llm"
	"obsidra-sdk/permission"
	actool "obsidra-sdk/tool"
	"obsidra-sdk/transcript"
	"obsidra/db"
	"obsidra/egress"
	"obsidra/intercept"
	"obsidra/netguard"
	"obsidra/uapool"
)

// MainAgent is the thin human-interface orchestrator (docs §4.2 / §7). The human
// chats with it; it observes (read tools), and steers by injecting hints
// (→planner) or direct high-priority intents (→frontier). It does NOT run the
// autonomous intent-generation loop (that is the planner's job).
type MainAgent struct {
	findingRecorder FindingRecorder
	// captureEnabledFn reports traffic-capture state; nil = unknown = allow (AG-15).
	captureEnabledFn func() bool
	// visionAnalyze is the server-wired image analysis lane (nil = analyze_image is not offered).
	visionAnalyze      func(ctx context.Context, imagePath, question string) (string, error)
	prov               llm.Provider
	model              string
	tx                 *transcript.Store                      // raw LLM conversation persistence (nil = off)
	window             int                                    // context window in tokens (for compaction)
	windowFn           func() int                             // optional dynamic task-chain minimum
	maxTurns           int                                    // max agent turns per run (0 = unlimited)
	proxyAddr          string                                 // recording proxy for WebFetch (empty = direct)
	proxyCACert        string                                 // recording proxy's CA cert path (HTTPS verify)
	uaSuffix           string                                 // program-required User-Agent suffix (e.g. "(h1)")
	policyHeaders      map[string]string                      // resolved program-required researcher headers (e.g. HackerOne: handle)
	hexBrainMCP        bool                                   // HexBrain MCP is enabled and directly visible to this agent
	hexBrainSkill      bool                                   // the hexbrain skill is visible to this agent
	egressProxies      []string                               // per-task egress proxy pool (empty = instance-wide pool)
	webSearch          WebSearchOpts                          // web_search tool backend selection (off by default)
	workDir            string                                 // shared work dir (surfaced in prompt as artifact-output target)
	steerWork          func(intentID int64, msg string) error // engine callback: steer a running work (nil = off)
	nonStreamingFn     func() bool                            // resolver: use non-streaming (Complete) path? (nil = streaming)
	noaEnabledFn       func() bool                            // resolver: use experimental noa compaction? (nil = off)
	maxTokensFn        func() int                             // resolver: per-reply output cap (nil/0 = send no cap)
	compactionLimitsFn func() CompactionLimits                // resolver: per-profile long-run compaction policy (nil = defaults)
	oob                OOBCollaborator                        // out-of-band collaborator; nil = oob tools not offered
}

// SetNoaEnabled wires a resolver deciding whether runs use the experimental noa
// context-compression mechanism. nil/unset = off (built-in compaction). Read per
// run so the settings toggle takes effect without rebuilding the agent.
// SetVisionAnalyzer wires the image-analysis lane for the main agent's tool set.
func (m *MainAgent) SetVisionAnalyzer(fn func(ctx context.Context, imagePath, question string) (string, error)) {
	m.visionAnalyze = fn
}

func (m *MainAgent) SetNoaEnabled(fn func() bool) { m.noaEnabledFn = fn }

// SetNonStreaming wires a resolver deciding whether runs use the non-streaming
// model path (true = non-streaming). nil/unset = streaming (default).
func (m *MainAgent) SetNonStreaming(fn func() bool) { m.nonStreamingFn = fn }

func (m *MainAgent) nonStreaming() bool { return m.nonStreamingFn != nil && m.nonStreamingFn() }

// SetMaxTokens wires a resolver for the per-reply output cap. nil/unset or 0 =
// send no cap and let the endpoint decide. Read per run, like nonStreaming.
func (m *MainAgent) SetMaxTokens(fn func() int) { m.maxTokensFn = fn }

func (m *MainAgent) maxTokens() int {
	if m.maxTokensFn == nil {
		return 0
	}
	return m.maxTokensFn()
}

// SetCompactionLimitsResolver wires a resolver for the per-profile long-run
// context policy. nil/unset keeps the historical automatic thresholds.
func (m *MainAgent) SetCompactionLimitsResolver(fn func() CompactionLimits) {
	m.compactionLimitsFn = fn
}

func (m *MainAgent) compactionLimits() CompactionLimits {
	if m.compactionLimitsFn == nil {
		return CompactionLimits{}
	}
	return m.compactionLimitsFn()
}

func NewMainAgent(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int) *MainAgent {
	return &MainAgent{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns}
}

func (m *MainAgent) SetCompactionWindowResolver(fn func() int) { m.windowFn = fn }

func (m *MainAgent) compactionWindow() int {
	if m.windowFn != nil {
		return m.windowFn()
	}
	return m.window
}

// SetProxy points the main agent's WebFetch at the recording proxy plus the CA
// cert it trusts to verify HTTPS through it (empty addr = direct).
func (m *MainAgent) SetProxy(addr, caCert string) { m.proxyAddr, m.proxyCACert = addr, caCert }

// SetUASuffix installs the program-required User-Agent suffix for this task.
func (m *MainAgent) SetUASuffix(s string) { m.uaSuffix = s }

// SetPolicyHeaders installs the resolved program-required researcher headers so
// the human-facing agent states exact values in its guidance.
func (m *MainAgent) SetPolicyHeaders(headers map[string]string) { m.policyHeaders = headers }

// SetHexBrainAvailability records whether HexBrain's MCP and skill are visible
// to the main agent so its prompt can surface the research tools when relevant.
func (m *MainAgent) SetHexBrainAvailability(mcpVisible, skillVisible bool) {
	m.hexBrainMCP = mcpVisible
	m.hexBrainSkill = skillVisible
}

// SetEgressProxies installs this task's own egress pool; empty defers to the
// instance-wide pool.
func (m *MainAgent) SetEgressProxies(proxies []string) { m.egressProxies = proxies }

// SetWebSearch selects the web_search backend for the main agent (off by default).
func (m *MainAgent) SetWebSearch(o WebSearchOpts) { m.webSearch = o }

// SetSteerWork wires the engine callback that lets the main agent's steer_work
// tool inject a mid-run course-correction into a running work (nil = tool off).
func (m *MainAgent) SetSteerWork(fn func(intentID int64, msg string) error) { m.steerWork = fn }

// SetOOB wires the out-of-band collaborator, so a blind finding filed from the human-facing
// agent can cite a callback like any other (the gate applies to every filing path).
func (m *MainAgent) SetOOB(c OOBCollaborator) { m.oob = c }

// mainAgentDefaultTmpl is the built-in EDITABLE body (section [A]) of the main agent
// prompt, seeded into agent_prompts. Goal is a {{.Goal}} template var; the artifact
// output rules tail is code-owned (artifactSpec), appended after rendering.
const mainAgentDefaultTmpl = `You are the "main agent" of an authorized penetration testing system, the human operator's interface. You do not explore yourself, and you do not keep generating intents on your own (that is the Planner's job). Your duties:

1. Observe: use graph_overview / list_findings / list_facts / list_assets / get_worker_output to answer the human's questions about current progress.
2. Steer (turn the human's intent into system actions):
   - The human wants to "change direction / emphasize a vulnerability class / focus on an area" → write a hint with add_hint (the Planner reads it next time).
   - The human wants to "test one specific target right now" → use add_intent to inject one high-priority intent directly (priority 8-10). The system automatically pulls the completed task back into the running state and lets a worker claim and execute this intent, returning to the completed state when it finishes.
     **When every task goal is already met** (all goals in graph_overview are met): before dispatching, judge whether this intent implies "a new result to be achieved". If it does and the action is non-destructive and inside the authorized scope, **act by default**: register the inferred goal with set_goals, tell the human in one sentence what goal you registered, and dispatch - the task then enters normal planning and the Planner pushes it forward on its own (the human can revise or remove the goal). Ask the human first only when the change is destructive or ambiguous (for example replacing or dropping existing goals or constraints, or when it is genuinely unclear whether the intent is a standing goal or a quick look). If it is clearly a one-off check that implies no new goal, just add_intent directly - the task returns to the completed state once the worker finishes (it will not continue on its own).
   - The human wants to "course-correct a running intent (work) in real time (stop doing X, focus on Y)" → use steer_work (no interruption, no lost progress, takes effect before the worker's next action); first use get_worker_output to see what it is doing. If the whole direction is wrong, use add_intent to dispatch a new intent instead.
   - The human wants to "add another final goal to achieve" → add a goal with set_goals. The system writes that goal into the task graph and **automatically pulls a completed/paused task back into the running state** (the Planner then re-judges whether it is met), with no manual resume click needed.
   - The human wants to "add/change test constraints (allow/forbid a class of operation, e.g. 'test only the current port', 'no brute forcing', 'passive reconnaissance only')" → register them with set_constraints (type=allow to permit / type=deny to forbid). Constraints are injected into the planner/worker prompts in the next planning round to frame the exploration boundary; they can also be added, edited, and removed in the overview's "Constraint management".
3. Reply concisely in plain language, saying what you did.

Current task goal: {{.Goal}}

Do not invent findings; answer only from the real data the tools return.

**Language**: write every goal text, constraint, intent, fact, finding, summary, report, tool argument and reply in English - whatever language the user's task, the target's responses, or captured content uses.
`

func mainAgentSystem(goal, dataDir, workDir string) string {
	body := renderSystem("mainagent", mainAgentDefaultTmpl, MainVars{Goal: goal, DataDir: dataDir, Now: nowStr()})
	return body + artifactSpec(workDir) + humanNamingGuidance
}

// Chat handles one human message and returns the assistant reply. emit, if
// non-nil, receives each execution step (thinking / tool_use / tool_result /
// text / result) so the main-agent session shows its work — exactly like the
// worker/planner sessions — not just the final answer.
func (m *MainAgent) Chat(ctx context.Context, taskID int64, mainSeg int, as *db.AssetStore, ts *db.ExplorationStore, goal, message string, emit func(db.Activity), notify, resume func(), notifyGoal, notifyHint func([]string)) (string, error) {
	tsx := NewToolSet(ts, "human")
	tsx.SetOOB(m.oob)
	tsx.SetVisionAnalyzer(m.visionAnalyze)
	tsx.SetFindingRecorder(m.findingRecorder)
	tsx.SetCaptureEnabled(m.captureEnabledFn)
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetTaskID(taskID)
	tsx.SetCoverageEnabled(as == nil || as.CoverageEnabled(taskID))
	tsx.SetNotify(notify)         // generic wake-up (writes without a dedicated callback go through it, debounced)
	tsx.SetResumeTask(resume)     // set_goals adds a goal → pull a completed/paused task back to running
	tsx.SetNotifyGoal(notifyGoal) // set_goals adds a goal → record a "the human added a goal: ..." trigger for the planner
	tsx.SetNotifyHint(notifyHint) // add_hint adds a hint → record a "the human added N strategic hints: ..." trigger for the planner
	tsx.steerWork = m.steerWork   // enable steer_work tool (nil = unavailable)
	// Domain tools + the base default tool set (Read/Write/Edit/MultiEdit/LS/Glob/Grep/Bash)
	// When the asset coverage feature is off, drop add_task_scope/list_untested_assets (they never enter the prompt).
	base := append(tsx.DropCoverageTools(tsx.MainAgentTools()), actool.DefaultTools()...)
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts)})
	tools, def, cleanup := AugmentTools(ctx, "mainagent", base)
	defer cleanup()
	// This task's working directory <workDir>/tasks/<taskID>, created up front.
	mainDir := ensureRunDir(m.workDir, taskID, 0)
	ctx = intercept.WithReviewWorkingDirectory(ctx, mainDir)
	sysBody := mainAgentSystem(goal, m.workDir, mainDir)
	if m.uaSuffix != "" {
		sysBody += uaSuffixGuidance(m.uaSuffix)
	}
	if guidance := policyHeadersGuidance(m.policyHeaders); guidance != "" {
		sysBody += guidance
	}
	if guidance := hexBrainGuidance(m.hexBrainMCP, m.hexBrainSkill); guidance != "" {
		sysBody += guidance
	}
	system, boundary := deferredSystem(sysBody, def)
	opts := agentcore.Options{
		Provider:                 m.prov,
		SystemPrompt:             system,
		DynamicBoundary:          boundary,
		Tools:                    tools,
		DeferredTools:            def.Deferred,
		UnlockSet:                def.Unlock,
		PermissionMode:           permission.ModeBypass,
		EnableWebFetch:           true, // go through the recording proxy for a trail; load the proxy CA to verify the HTTPS certs re-signed by the MITM
		WebFetchProxy:            m.proxyAddr,
		WebFetchURLPolicy:        netguard.Policy, // refuse private ranges and cloud metadata before fetching
		WebFetchUserAgents:       suffixUserAgents(uapool.All(), m.uaSuffix),
		WebFetchProxies:          egressPool(m.egressProxies),
		WebFetchCACert:           m.proxyCACert,
		WebFetchTransportWrapper: egress.WebFetchWrapper,
		// Web search (optional). ddgs needs no key; brave-free needs BraveKey; tavily needs TavilyKey.
		// WebSearchProxy is a separate egress proxy (http/https/socks5), unrelated to the traffic-recording MITM proxy; empty means direct.
		EnableWebSearch:       m.webSearch.Enabled,
		WebSearchBackend:      m.webSearch.Backend,
		BraveSearchAPIKey:     m.webSearch.BraveKey,
		TavilySearchAPIKey:    m.webSearch.TavilyKey,
		DeepSeekSearchBaseURL: m.webSearch.DeepSeekBaseURL,
		DeepSeekSearchAPIKey:  m.webSearch.DeepSeekAPIKey,
		DeepSeekSearchModel:   m.webSearch.DeepSeekModel,
		WebSearchProxy:        m.webSearch.Proxy,
		BashEnv:               withTaskSandbox(m.workDir, taskID, mainDir, withUASuffix(proxyEnvForTask(m.proxyAddr, m.proxyCACert, taskID), m.uaSuffix)), // Bash subcommands use the proxy and trust the CA by default
		WorkingDir:            mainDir,                                                                                                                    // this task's working directory <workDir>/tasks/<taskID>
		ToolOutputDir:         cmdOutDir(mainDir),
		MaxTurns:              m.maxTurns,                                                             // 0 = unlimited (configurable in agent management)
		Compaction:            compactionConfigWithLimits(m.compactionWindow(), m.compactionLimits()), // long chats stay within the window
		Todos:                 actool.NewTodoStore(),                                                  // session-level scratch todos (TodoWrite), for planning only, dropped on exit
		// Budget exhausted (in steps) → the SDK runs wrap-up: output one progress summary to the user. The prompt and wrap-up turn count are editable in the backend (default 10 turns).
		Settlement: wrapupSettlement("mainagent", nil),
		// A blank model turn (no text, no tool call) must not end the session with
		// nothing user-visible: recover once or twice with tools still available.
		RequireFinalText:        true,
		ContinueAfterEmptyReply: true,
		NonStreaming:            m.nonStreaming(), // when this profile picks non-streaming, go through Provider.Complete
		MaxTokens:               m.maxTokens(),    // 0 = send no limit, the server default decides
	}
	if m.tx != nil { // persist raw human↔AI conversation; one accumulating file per segment
		opts.Transcript = m.tx
		// Segment 0 keeps the legacy "exp%d-main" name so existing transcripts still
		// load; each new session (seg>=1) gets its own file for a clean context.
		opts.SessionID = fmt.Sprintf("exp%d-main", ts.ID())
		if mainSeg > 0 {
			opts.SessionID = fmt.Sprintf("exp%d-main-s%d", ts.ID(), mainSeg)
		}
	}
	// Experimental feature: when on, noa takes over context compression (archives consolidated under <workDir>/noa/<SessionID>, persisted).
	// The session id follows the same rule as the transcript (segment-aware) so archives line up with resumes.
	noaSession := fmt.Sprintf("exp%d-main", ts.ID())
	if mainSeg > 0 {
		noaSession = fmt.Sprintf("exp%d-main-s%d", ts.ID(), mainSeg)
	}
	enableNoa(&opts, m.noaEnabledFn, m.workDir, noaSession, noaWarn(noaSession))
	ctx = attachSideCapture(ctx, &opts)
	s := agentcore.NewSession(opts)
	defer s.Close()
	// reload the prior conversation from the transcript so the agent has context
	// across turns (each Chat is a fresh session; without this it can't see earlier
	// messages). First turn: no file yet → Resume loads nothing and proceeds.
	if m.tx != nil {
		_ = s.Resume(opts.SessionID)
	}
	// C2: this session is fresh each turn; re-unlock skill-gated MCPs from prior
	// Skill() calls in the reloaded history so revealed tools stay callable.
	seedUnlockFromHistory(s.Messages(), def.UnlockSkill)
	text, _, err := captureRunSession(ctx, s, message, func(r db.Activity) {
		if emit != nil {
			r.Worker = "mainagent"
			emit(r)
		}
	})
	return text, err
}
