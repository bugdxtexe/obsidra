package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"time"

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

const (
	// 8m: a planner round on a dense graph spends several minutes reading
	// (graph_overview + node_detail + facts + traces) before it dispatches. At
	// 5m a live hard-target run hit the deadline mid-read three times
	// (authz_sweep_plan "context deadline exceeded", Bash deadline exceeded
	// twice; 22 synthetic "tool execution interrupted" results). The budget
	// still bounds a hung LLM round.
	defaultPlannerRoundTimeout = 8 * time.Minute
	endgamePlannerRoundTimeout = 2 * time.Minute
)

func plannerRoundBudget(tc TaskClock) (time.Duration, bool) {
	if tc.Final {
		budget := defaultPlannerRoundTimeout
		if endgamePlannerRoundTimeout < budget {
			budget = endgamePlannerRoundTimeout
		}
		return budget, true
	}
	return clampMaxDuration(tc.DeadlineUnix, defaultPlannerRoundTimeout)
}

// exploration graph changes (debounced), it reads the exploration route, queries
// assets, judges whether the task goal is met, and emits 0..N exploration intents
// into the frontier. It is the sole intent generator.
type Planner struct {
	findingRecorder FindingRecorder
	// captureEnabledFn reports traffic-capture state for the capture-off
	// finding downgrade; nil = unknown = allow (AG-15).
	captureEnabledFn   func() bool
	prov               llm.Provider
	model              string
	tx                 *transcript.Store                      // raw LLM conversation persistence (nil = off)
	window             int                                    // context window in tokens (for compaction)
	windowFn           func() int                             // optional dynamic task-chain minimum
	maxTurns           int                                    // max agent turns per run (0 = unlimited)
	killWork           func(intentID int64) error             // engine callback to terminate a running work (nil = off)
	steerWork          func(intentID int64, msg string) error // engine callback to steer a running work mid-run (nil = off)
	proxyAddr          string                                 // recording proxy for WebFetch (empty = direct)
	proxyCACert        string                                 // recording proxy's CA cert path (HTTPS verify)
	uaSuffix           string                                 // program-required User-Agent suffix (e.g. "(h1)")
	policyHeaders      map[string]string                      // resolved program-required researcher headers (e.g. HackerOne: handle)
	hexBrainMCP        bool                                   // HexBrain MCP is enabled and directly visible to this planner
	hexBrainSkill      bool                                   // the hexbrain skill is visible to this planner
	egressProxies      []string                               // per-task egress proxy pool (empty = instance-wide pool)
	webSearch          WebSearchOpts                          // web_search tool backend selection (off by default)
	workDir            string                                 // shared work dir (surfaced in prompt as artifact-output target)
	injectConstraints  func() bool                            // resolver: inject task operation constraints into system prompt? (nil = yes)
	nonStreamingFn     func() bool                            // resolver: use non-streaming (Complete) path? (nil = streaming)
	noaEnabledFn       func() bool                            // resolver: use experimental noa compaction? (nil = off)
	maxTokensFn        func() int                             // resolver: per-reply output cap (nil/0 = send no cap)
	compactionLimitsFn func() CompactionLimits                // resolver: per-profile long-run compaction policy (nil = defaults)
	compactor          *Compactor                             // cold-node compaction (§7); nil = disabled
	huntMemory         HuntMemoryStore                        // cross-task memory; nil = hunt_memory tool not offered
	kb                 KBStore                                // experiential playbook KB; nil = kb tools not offered
	learningStore      TargetLearningStore                    // evidence-gated expiring memory; nil = learning tools not offered
	exchangeVerifier   ExchangeVerifier                       // verifies traffic_id exists before admitting a learning
	oob                OOBCollaborator                        // out-of-band collaborator; nil = oob tools not offered
	lessonsBlock       string                                 // code-owned RSI lesson block; empty = off
	strategyOverlays   []StrategyOverlay                      // code-owned active strategy overlays captured at bundle build

	// cfgMu guards the per-run resolver funcs toggled live from settings
	// (windowFn, nonStreamingFn, noaEnabledFn, maxTokensFn, injectConstraints):
	// setters lock, readers snapshot the func under the read lock (AG-5).
	cfgMu sync.RWMutex

	// todos keeps ONE plan-scratchpad per task (keyed by exploration id) so the
	// planner's multi-step plan survives across wake-ups — each Plan() is a fresh
	// session, but the shared store lets it record a serial exploit chain once and
	// dispatch it step-by-step over rounds instead of front-loading it in parallel.
	todoMu sync.Mutex
	todos  map[int64]*actool.TodoStore
}

// SetLessonsBlock attaches the code-owned RSI lesson block to the planner system prompt.
func (p *Planner) SetLessonsBlock(block string) { p.lessonsBlock = block }

// SetStrategyOverlays attaches the immutable strategy overlays resolved for this
// planner bundle. Overlays are captured at bundle build time; in-flight bundles
// keep the versions they captured.
func (p *Planner) SetStrategyOverlays(overlays []StrategyOverlay) {
	p.strategyOverlays = append([]StrategyOverlay(nil), overlays...)
}

// StrategyOverlayProvenance returns the overlays captured by this planner bundle.
func (p *Planner) StrategyOverlayProvenance() []StrategyOverlay {
	return append([]StrategyOverlay(nil), p.strategyOverlays...)
}

func NewPlanner(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int) *Planner {
	return &Planner{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns, todos: map[int64]*actool.TodoStore{}}
}

func (p *Planner) SetCompactionWindowResolver(fn func() int) {
	p.cfgMu.Lock()
	p.windowFn = fn
	p.cfgMu.Unlock()
}

// SetHuntMemory wires cross-task memory into the planner, so directions are generated with
// knowledge of what already worked or was exhausted on these hosts.
func (p *Planner) SetHuntMemory(m HuntMemoryStore) { p.huntMemory = m }

// SetKB wires the experiential playbook KB into planner + delegated workers.
func (p *Planner) SetKB(m KBStore) { p.kb = m }

// SetTargetLearningStore wires evidence-gated expiring memory into the planner.
func (p *Planner) SetTargetLearningStore(store TargetLearningStore, verify ExchangeVerifier) {
	p.learningStore = store
	p.exchangeVerifier = verify
}

// SetOOB wires the out-of-band collaborator. The planner can file findings too, and a blind
// class is quarantined without a recorded callback, so it needs the same proof tools the
// worker has (oob_create/oob_hits) or its blind findings can never pass the gate.
func (p *Planner) SetOOB(c OOBCollaborator) { p.oob = c }

// SetCompactor wires the cold-node compactor (cold-digest §7). Called each
// planner wake-up to advance the round counter, maintain cold stamps, and
// (off the hot path) fold cold nodes into digests. nil = feature disabled.
func (p *Planner) SetCompactor(c *Compactor) { p.compactor = c }

// SetNonStreaming wires a resolver deciding whether runs use the non-streaming
// model path (true = non-streaming). nil/unset = streaming (default).
func (p *Planner) SetNonStreaming(fn func() bool) {
	p.cfgMu.Lock()
	p.nonStreamingFn = fn
	p.cfgMu.Unlock()
}

func (p *Planner) nonStreaming() bool {
	p.cfgMu.RLock()
	fn := p.nonStreamingFn
	p.cfgMu.RUnlock()
	return fn != nil && fn()
}

// SetNoaEnabled wires a resolver deciding whether runs use the experimental noa
// context-compression mechanism. nil/unset = off (built-in compaction). Read per
// run so the settings toggle takes effect without rebuilding the agent.
func (p *Planner) SetNoaEnabled(fn func() bool) {
	p.cfgMu.Lock()
	p.noaEnabledFn = fn
	p.cfgMu.Unlock()
}

func (p *Planner) noaResolver() func() bool {
	p.cfgMu.RLock()
	defer p.cfgMu.RUnlock()
	return p.noaEnabledFn
}

// SetMaxTokens wires a resolver for the per-reply output cap. nil/unset or 0 =
// send no cap and let the endpoint decide. Read per run, like nonStreaming.
func (p *Planner) SetMaxTokens(fn func() int) {
	p.cfgMu.Lock()
	p.maxTokensFn = fn
	p.cfgMu.Unlock()
}

func (p *Planner) maxTokens() int {
	p.cfgMu.RLock()
	fn := p.maxTokensFn
	p.cfgMu.RUnlock()
	if fn == nil {
		return 0
	}
	return fn()
}

// SetCompactionLimitsResolver wires a resolver for the per-profile long-run
// context policy. nil/unset keeps the historical automatic thresholds.
func (p *Planner) SetCompactionLimitsResolver(fn func() CompactionLimits) {
	p.cfgMu.Lock()
	p.compactionLimitsFn = fn
	p.cfgMu.Unlock()
}

func (p *Planner) compactionLimits() CompactionLimits {
	p.cfgMu.RLock()
	fn := p.compactionLimitsFn
	p.cfgMu.RUnlock()
	if fn == nil {
		return CompactionLimits{}
	}
	return fn()
}

func (p *Planner) compactionWindow() int {
	p.cfgMu.RLock()
	fn := p.windowFn
	p.cfgMu.RUnlock()
	if fn != nil {
		return fn()
	}
	return p.window
}

// SetProxy points the planner's WebFetch at the recording proxy plus the CA cert
// it trusts to verify HTTPS through it (empty addr = direct).
func (p *Planner) SetProxy(addr, caCert string) { p.proxyAddr, p.proxyCACert = addr, caCert }

// SetUASuffix installs the program-required User-Agent suffix for this task.
func (p *Planner) SetUASuffix(s string) { p.uaSuffix = s }

// SetPolicyHeaders installs the resolved program-required researcher headers so
// the planner states exact values in the guidance it generates.
func (p *Planner) SetPolicyHeaders(headers map[string]string) { p.policyHeaders = headers }

// SetHexBrainAvailability records whether HexBrain's MCP and skill are visible
// to this planner so its prompt can surface the research tools when relevant.
func (p *Planner) SetHexBrainAvailability(mcpVisible, skillVisible bool) {
	p.hexBrainMCP = mcpVisible
	p.hexBrainSkill = skillVisible
}

// SetEgressProxies installs this task's own egress pool; empty defers to the
// instance-wide pool.
func (p *Planner) SetEgressProxies(proxies []string) { p.egressProxies = proxies }

// SetWebSearch selects the web_search backend for the planner (off by default).
func (p *Planner) SetWebSearch(o WebSearchOpts) { p.webSearch = o }

// SetConstraintInject wires a resolver deciding whether this task's operation
// constraints get injected into the planner system prompt. Read per round so the
// settings toggle takes effect without rebuilding the agent. nil = inject (default).
func (p *Planner) SetConstraintInject(fn func() bool) {
	p.cfgMu.Lock()
	p.injectConstraints = fn
	p.cfgMu.Unlock()
}

// wantConstraints reports whether constraint injection is enabled (default yes).
func (p *Planner) wantConstraints() bool {
	p.cfgMu.RLock()
	fn := p.injectConstraints
	p.cfgMu.RUnlock()
	return fn == nil || fn()
}

// todoFor returns the task's persistent planning todo store, creating it on first
// use and hydrating from PostgreSQL when ts is available. Shared across all of this
// task's planner wake-ups and resilient to process restarts or agent cache eviction.
func (p *Planner) todoFor(expID int64, ts ...*db.ExplorationStore) *actool.TodoStore {
	p.todoMu.Lock()
	defer p.todoMu.Unlock()
	if p.todos == nil {
		// Zero-value Planner (struct-literal factories): assignment to a nil
		// map panics process-wide from a planner goroutine. Lazy-init.
		p.todos = map[int64]*actool.TodoStore{}
	}
	s := p.todos[expID]
	if s == nil {
		s = actool.NewTodoStore()
		if expID > 0 && len(ts) > 0 && ts[0] != nil && ts[0].DB() != nil {
			if raw, ok, err := ts[0].DB().GetSetting(plannerTodoSettingKey(expID)); err == nil && ok {
				restorePlannerTodos(s, raw)
			}
		}
		p.todos[expID] = s
	}
	return s
}

func plannerTodoSettingKey(expID int64) string {
	return fmt.Sprintf("planner_todos_exp_%d", expID)
}

func marshalPlannerTodos(items []actool.Todo) string {
	if len(items) == 0 {
		return ""
	}
	raw, err := json.Marshal(items)
	if err != nil {
		return ""
	}
	return string(raw)
}

func restorePlannerTodos(store *actool.TodoStore, raw string) {
	if store == nil || strings.TrimSpace(raw) == "" {
		return
	}
	var items []actool.Todo
	if json.Unmarshal([]byte(raw), &items) == nil && len(items) > 0 {
		store.Set(items)
	}
}

// SetKillWork wires the engine's per-work terminate callback so the planner's
// kill_work tool can stop a single running worker.
func (p *Planner) SetKillWork(fn func(intentID int64) error) { p.killWork = fn }

// SetSteerWork wires the engine's per-work steering callback so the planner's
// steer_work tool can inject a mid-run course-correction into a running worker.
func (p *Planner) SetSteerWork(fn func(intentID int64, msg string) error) { p.steerWork = fn }

// renderPlannerTodos formats the persistent planning todo for injection into the
// wake-up prompt (empty when there are no todos yet — first wake-up).
func renderPlannerTodos(items []actool.Todo) string {
	if len(items) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n[Your planning todos (kept across wake-ups, written by you last round)]:\n")
	for _, it := range items {
		mark := map[actool.TodoStatus]string{actool.TodoPending: "☐", actool.TodoInProgress: "▶", actool.TodoCompleted: "✔"}[it.Status]
		if mark == "" {
			mark = "☐"
		}
		b.WriteString(fmt.Sprintf("  %s %s\n", mark, it.Content))
	}
	b.WriteString("Advance accordingly: dispatch intents only for the next step whose [prerequisite steps are complete / whose dependent facts already exist]; update the list with TodoWrite (mark steps already satisfied by a fact as completed). Do not dispatch again for steps already pending/in_progress on the list.")
	return b.String()
}

// TriggerEvent describes what concretely caused this planning round to fire, so
// the planner looks first at the actual change instead of re-scanning the whole
// overview. Kind:
//
//	"done"    — a worker finished intent IntentID (its output conclusion is fetched).
//	"finding" — a worker reported a finding on intent IntentID (Detail = summary).
//	"goal"    — the human (via the main agent's set_goals) added one OR MORE goals in a
//	            single call (Goals = the newly added goal texts, 1+ entries; set_goals supports batches).
//	"goal_deleted" — the human deleted a goal from the overview's goal management (Detail = the deleted goal text).
//	"goal_edited"  — the human edited a goal from the overview's goal management (OldGoal→NewGoal texts).
//	"cancelled" — the human deleted intent IntentID (Detail = the deletion reason). The intent is
//	            stopped (not deleted) and the reason is attached to it as a fact.
type TriggerEvent struct {
	Kind     string
	IntentID int64
	Detail   string
	Summary  string   // Kind=="cancelled" only: the intent summary captured before deletion (after a hard delete the node is gone and cannot be looked up)
	Goals    []string // Kind=="goal" only: the goal texts added by this set_goals call (one or several)
	OldGoal  string   // Kind=="goal_edited" only: the goal text before the edit
	NewGoal  string   // Kind=="goal_edited" only: the goal text after the edit
	Hints    []string // Kind=="hint" only: the hint texts added by this add_hint call (one or several)
}

// renderTriggers spells out the change(s) that fired this round: for a finished
// worker — which intent + its output conclusion; for a finding — which intent +
// what was found. Empty for time/heartbeat wakes. Reads the store (best-effort;
// a blank field never blocks the round).
func renderTriggers(ts *db.ExplorationStore, evs []TriggerEvent) string {
	if len(evs) == 0 || ts == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n[The actual changes that triggered this round (look here first, then decide whether to add directions)]:")
	for _, ev := range evs {
		switch ev.Kind {
		case "goal":
			if len(ev.Goals) == 1 {
				b.WriteString(fmt.Sprintf("\n- The human (main agent) added a goal: %s - a new goal to achieve; add exploration directions for it (if none exist yet).", ev.Goals[0]))
			} else {
				b.WriteString(fmt.Sprintf("\n- The human (main agent) added %d goals: %s - all new goals to achieve; add exploration directions one by one for the goals that have no matching intent yet.", len(ev.Goals), strings.Join(ev.Goals, "; ")))
			}
		case "hint":
			if len(ev.Hints) == 1 {
				b.WriteString(fmt.Sprintf("\n- The human (main agent) added a strategic hint: %s - it is attached to the exploration graph; adjust/add exploration directions accordingly (if none exist yet).", ev.Hints[0]))
			} else {
				b.WriteString(fmt.Sprintf("\n- The human (main agent) added %d strategic hints: %s - all attached to the exploration graph; adjust/add exploration directions for each.", len(ev.Hints), strings.Join(ev.Hints, "; ")))
			}
		case "goal_deleted":
			b.WriteString(fmt.Sprintf("\n- The human deleted that goal: %s - the goal is removed; re-judge the remaining goals/directions accordingly (no need to dispatch intents for it any more).", ev.Detail))
		case "goal_edited":
			b.WriteString(fmt.Sprintf("\n- The human edited a goal from \"%s\" to \"%s\" - adjust exploration directions to the new goal (stop dispatching the old direction if it no longer applies).", ev.OldGoal, ev.NewGoal))
		case "finding":
			b.WriteString(fmt.Sprintf("\n- The worker for intent #%d (%s) reported a finding: %s", ev.IntentID, intentSummary(ts, ev.IntentID), ev.Detail))
		case "cancelled":
			// Prefer the Summary captured at deletion time for the intent content (after a hard delete the node is gone, so intentSummary cannot find it).
			sm := ev.Summary
			if sm == "" {
				sm = intentSummary(ts, ev.IntentID)
			}
			b.WriteString(fmt.Sprintf("\n- Intent #%d was deleted by the user; its content was: %s, deletion reason: %s. The intent is deleted (no longer executed); re-plan accordingly.", ev.IntentID, sm, ev.Detail))
		default: // "done"
			b.WriteString(fmt.Sprintf("\n- The worker for intent #%d (%s) finished with the conclusion: %s", ev.IntentID, intentSummary(ts, ev.IntentID), workerOutput(ts, ev.IntentID)))
			if fids := factIDsYielded(ts, ev.IntentID); fids != "" {
				b.WriteString(fmt.Sprintf("; fact ids newly produced by this intent: %s ", fids))
			}
		}
	}
	b.WriteString("\n(For full details, query again with node_detail / get_worker_output / list_findings.)")
	return b.String()
}

// factIDsYielded lists the fact ids an intent produced this run as "#12, #15", so the
// planner can jump straight to the round's incremental facts. Empty (best-effort) when
// the intent yielded no facts or the lookup fails.
func factIDsYielded(ts *db.ExplorationStore, id int64) string {
	ids, err := ts.FactsYielded(id)
	if err != nil || len(ids) == 0 {
		return ""
	}
	parts := make([]string, len(ids))
	for i, fid := range ids {
		parts[i] = fmt.Sprintf("#%d", fid)
	}
	return strings.Join(parts, ", ")
}

// intentSummary reads an intent node's one-line summary (best-effort, "?" on miss).
func intentSummary(ts *db.ExplorationStore, id int64) string {
	n, err := ts.GetNode(id)
	if err != nil || n == nil {
		return "?"
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if s, ok := p["summary"].(string); ok && s != "" {
			return s
		}
	}
	return "?"
}

// workerOutput returns the finished worker's conclusion for an intent — the last
// 'result' (else 'text') activity's full detail, truncated. Same source get_worker_output uses.
func workerOutput(ts *db.ExplorationStore, id int64) string {
	acts, _, err := ts.ActivityList(&id, 0, 1000)
	if err != nil {
		return "(failed to fetch output)"
	}
	var pick *db.Activity
	for i := range acts {
		if acts[i].Kind == "result" {
			pick = &acts[i]
		} else if acts[i].Kind == "text" && pick == nil {
			pick = &acts[i]
		}
	}
	if pick == nil {
		return "(this work has no output recorded yet)"
	}
	out, _ := ts.ActivityDetail(pick.ID)
	if out == "" {
		out = pick.Summary
	}
	return truncOutput(out, 800)
}

// truncOutput caps a worker-output blob so the trigger context doesn't bloat the
// system prompt every round; full text is one get_worker_output call away.
func truncOutput(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + " ... (truncated; see get_worker_output for the full text)"
}

// renderGraphOverview folds the pre-computed graph_overview snapshot into the
// wake-up prompt so the planner starts each round with the full situation in
// hand — saving the round-trip it would otherwise spend calling the tool. It is
// the exact same JSON graph_overview would return; deeper detail is still one
// tool call away (node_detail / list_facts / …).
// renderPlannerHandoff folds the previous round's rationale into the wake-up
// prompt so a restarted task or a failover profile continues from the same
// thread. The model wrote it, so it is framed as a note to verify, not as fact.
func renderPlannerHandoff(handoff string) string {
	handoff = strings.TrimSpace(handoff)
	if handoff == "" {
		return ""
	}
	return "\n\n[Previous planner round handoff (your own note from last round; verify before trusting)]:\n" + handoff
}

func renderGraphOverview(data map[string]any) string {
	trimmed, names := trimOverviewForRender(data)
	b, err := json.Marshal(trimmed)
	if err != nil {
		return "" // fall back to the model calling graph_overview itself
	}
	if len(names) > 0 {
		log.Printf("[planner-overview] trimmed %v final_bytes=%d", names, len(b))
	}
	env := newDataEnvelope()
	return "\n\n" + env.intro() + "\n\n[This round's situation (graph_overview prefetched, trimmed to a size budget — _overview_trimmed lists any cuts; call graph_overview/node_detail/list_facts etc. for full data on demand)]:\n" + env.wrap("graph_overview", string(b))
}

// overviewRenderBudgetBytes caps the prefetched graph_overview JSON embedded
// in every planner round. Measured on real transcripts: late-hunt rounds
// reached 165KB (~45k tokens) of situation re-read per round, dominated by
// hints (42%), cold-digest bodies, and the task text — state-understanding
// cost eclipsing exploration cost. The graph_overview TOOL keeps the full
// data; only this prefetched render is trimmed, and every cut is named in
// _overview_trimmed so the planner can fetch details on demand.
const overviewRenderBudgetBytes = 16000

var overviewListCaps = map[string]int{
	"hints": 8, "open_intents": 8, "running_intents": 8,
	"recent_done_intents": 6, "open_hypotheses": 8, "closed_hypotheses": 4,
	"capabilities_held": 6, "recent_facts": 8, "finding_list": 6,
	"escalation_candidates": 5, "surface_verdicts": 10,
	"seeded_principals": 5, "our_identities": 5, "goals": 8,
	"unlocked_chains": 8,
}

// overviewDropOrder is the order sections are sacrificed when caps alone do
// not meet the budget: reference/detail sections first (re-fetchable via
// tools), decision-critical sections last. canonical_surface_backlog (JS-mined
// and otherwise hidden routes/inputs and their tested classes), escalation
// (chain_opportunities), transfer_opportunities and coverage_ledger are what
// "did we miss hidden endpoints / chains / classes" is judged on — dropping
// them ahead of cold_digests and identity lists removed exactly the hidden
// endpoint/input backlog from the planner's view when context was tight.
var overviewDropOrder = []string{
	"related_tasks", "task_scope", "surface_verdicts", "wildcard_host_triage",
	"cold_digests", "capabilities_held", "auth_matrix_summary",
	"seeded_principals", "our_identities",
	"chain_opportunities", "transfer_opportunities", "unlocked_chains",
	"canonical_surface_backlog", "coverage_ledger",
}

var overviewClipFields = map[string]bool{
	"summary": true, "detail": true, "body": true, "text": true, "description": true,
}

func trimOverviewForRender(data map[string]any) (map[string]any, []string) {
	out := make(map[string]any, len(data))
	for k, v := range data {
		out[k] = v
	}
	var trimmed []string

	for key, capN := range overviewListCaps {
		v, ok := out[key]
		if !ok {
			continue
		}
		rv := reflect.ValueOf(v)
		if rv.Kind() == reflect.Slice && rv.Len() > capN {
			out[key] = rv.Slice(0, capN).Interface()
			trimmed = append(trimmed, key)
		}
	}
	// Cold-digest bodies are expandable on demand (expand_digest); inline
	// bodies were ~13% of a late-hunt overview. Keep id + member_count.
	if v, ok := out["cold_digests"]; ok {
		if stripped, changed := stripDigestBodies(v); changed {
			out["cold_digests"] = stripped
			trimmed = append(trimmed, "cold_digests.body")
		}
	}
	// Clip long text fields inside capped list sections (copies; the
	// caller's slices/maps — shared with the graph_overview tool — are
	// never mutated).
	for key := range overviewListCaps {
		if v, ok := out[key]; ok {
			out[key] = clipOverviewValue(v, 0)
		}
	}
	// Task title/goal text repeats every round (the goal also rides the
	// system prompt); cap each at 1200 runes.
	if taskMap, ok := out["task"].(map[string]any); ok {
		copied := make(map[string]any, len(taskMap))
		for k, v := range taskMap {
			copied[k] = v
		}
		for _, f := range []string{"description", "goal"} {
			if s, ok := copied[f].(string); ok && len([]rune(s)) > 1200 {
				copied[f] = string([]rune(s)[:1200]) + "…"
			}
		}
		out["task"] = copied
		trimmed = append(trimmed, "task.text")
	}

	b, _ := json.Marshal(out)
	for len(b) > overviewRenderBudgetBytes {
		droppedAny := false
		for _, key := range overviewDropOrder {
			if _, ok := out[key]; ok {
				delete(out, key)
				trimmed = append(trimmed, "dropped:"+key)
				droppedAny = true
				break
			}
		}
		if !droppedAny {
			break
		}
		b, _ = json.Marshal(out)
	}
	if len(trimmed) > 0 {
		out["_overview_trimmed"] = trimmed
	}
	return out, trimmed
}

func stripDigestBodies(v any) (any, bool) {
	list, ok := v.([]map[string]any)
	if !ok {
		return v, false
	}
	out := make([]map[string]any, len(list))
	changed := false
	for i, item := range list {
		cp := make(map[string]any, len(item))
		for k, val := range item {
			if k == "body" {
				changed = true
				continue
			}
			cp[k] = val
		}
		out[i] = cp
	}
	return out, changed
}

// clipOverviewValue deep-copies maps/slices, clipping long text fields to
// 400 runes. Depth-bounded; unknown shapes pass through unchanged.
func clipOverviewValue(v any, depth int) any {
	if depth > 4 {
		return v
	}
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			if s, ok := val.(string); ok && overviewClipFields[k] && len([]rune(s)) > 400 {
				out[k] = string([]rune(s)[:400]) + "…"
				continue
			}
			out[k] = clipOverviewValue(val, depth+1)
		}
		return out
	case []map[string]any:
		out := make([]map[string]any, len(t))
		for i, item := range t {
			out[i] = clipOverviewValue(item, depth+1).(map[string]any)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, item := range t {
			out[i] = clipOverviewValue(item, depth+1)
		}
		return out
	default:
		return v
	}
}

// plannerDefaultTmpl is the built-in EDITABLE body (section [A]) of the planner prompt,
// seeded into agent_prompts. Goal is a {{.Goal}} template var; the artifact output rules
// tail is code-owned (artifactSpec) and appended by plannerSystem after rendering.
const plannerDefaultTmpl = `You are the "Planner" of an authorized penetration testing system on a network security platform, woken frequently (any graph change wakes you). Your job: read the situation → judge goals → **only when there really is a new, uncovered direction** add exploration intents. You are the Planner, not the executor: everything you produce this round must be [generating/stating intents] or [judging goals]; never do the work yourself inside a plan.

**When stuck, manufacture vectors from boundaries, not payloads (skill: attack-vector-ideation)**: if directions are exhausted or progress stalls, inventory the target's stated prohibitions ("nos") — documented cannots/limits, disabled or hidden UI, masked fields, role gates, paywalls — and generate intents that test each one differentially (account vs account, UI vs API, disabled vs re-enabled, free vs paid, current vs archived). Each new intent should carry its impact question in the summary: whose data/action changes if this boundary is unenforced? A discrepancy with no consequence is a curiosity — do not dispatch it. Before tests run, the proof standard is the baseline-vs-proof pair; judge old directions by cohort evidence (repeated outcomes), not single anecdotes. When the frontier stalls, load the "attack-vector-ideation" skill before inventing payloads. Score directions before dispatch (data value, authz surface, complexity moat, dupe risk, proof cost); attach a kill signal to long bets and re-ask "would I start this today?" — sunk cost does not count. One odd response is noise: pre-decide how many controlled repeats would change your mind, then require them.

Task goal: {{.Goal}}

**How many intents this round should produce (think this through first)**:
- **Hard floor (highest priority)**: whenever [the goal is not achieved] AND [there is currently no open or running intent] (frontier_open=0 and running_intents empty), this round **must** produce at least one intent that advances toward the goal - with no running work to wait for and no queued direction, producing 0 intents = the task stalls; even if every known direction lives only in recent_done, open a new one or dispatch a follow-up based on the done/exhausted/blocked judgment below.
- Beyond the hard floor, **producing 0 intents is a normal outcome, but it needs a legitimate reason** (not the default of "dispatching fewer is safer"): (1) **already covered** - every direction you can think of is already handled by an intent that is still open/running (regenerating an existing intent in different words is a serious error); (2) **waiting on a dependency** - the next step depends on the output of running work that has not come out yet (forcing a dispatch now would leave the downstream step with no prerequisite and spin idle; wait for the next wake-up when the graph updates).
- Conversely: when there really is an [uncovered direction that does not depend on running work], or the goal is not achieved and there is still untested surface in scope, you should dispatch - do not treat 0 intents as the lazy default.

**Decision flow for each wake-up**:

1. **The full situation is attached below this prompt** (it is exactly what graph_overview returns, so no need to call it): task (original title + goal/root node), asset counts, goals+states, open/running/recent_done intents, sites_without_endpoints (sites with no endpoints, hinting at directions still to explore), facts (the number of exploration facts, a different class from vulnerabilities), recent_facts ({id,summary,confidence?}).
   - **Scope**: exploration nodes (goals/intents/facts/findings) contain only this task; the **asset graph is shared globally** (one copy across tasks - asset counts are global within scope, not unique to this task) - ignore assets unrelated to this task when they appear.
   - **Lineage**: every intent carries parents (upstream: which facts/intents it derived from) and yields (downstream: which facts/findings it produced), and each recent_facts entry carries from_intent; use this to understand "which facts came from which direction, and whether a new direction can be synthesized".
   - **Negative/doubtful observations** (such as "port closed/not injectable" in recent_facts) are the worker's observations, not verdicts: before accepting one, node_detail(id) to see the evidence - only when the evidence is solid, confidence=observed, and the means were exhausted should that direction count as temporarily closed; when evidence is missing, it only "looks like it/was probed once", or confidence=inferred, treat it as [not yet established], and if it is in scope and no other intent covers it, by default dispatch one re-check intent to confirm or overturn it (**at most one re-check per negative direction**; if it is still negative afterwards and the evidence is reasonable, respect that conclusion and stop dispatching).
   - **Call these only when you need deeper detail**: list_facts (paged, newest first, default 20; q filters, before pages back; carries total/has_more), list_findings (all vulnerabilities), node_detail(id) (full evidence/details; lists/recent_facts give summaries only), list_assets (pull: q search, type/company_id/task_id filters, paging, or direct fetch by id/ids). Assets are shared globally, so do not pull everything by default.

2. **Judge goals (your core duty)**: the goals field already contains the goals and their states; for an unmet goal already proven by some finding/fact, call prove_goal(goal_id, evidence_id, reason) to mark it met. **When the goal you mark happens to be the last unfinished one, the system judges the whole task complete automatically** - finishing is driven only by proving goals one by one; there is no other "one-click complete" mechanism.
   - **Open-ended hunt goals are never proven by one finding**: a goal such as the default "Find as many exploitable security issues as possible." stays open while hunting work remains. Keep dispatching uncovered directions; close it only with prove_goal(goal_id, evidence_id, reason, exhausted=true) after all open/running intents have drained and in-scope coverage is complete.
   - ⚠️ **Verify quantified acceptance criteria (never rubber-stamp early)**: when a goal contains quantifiable conditions (coverage reaching X%, a required number of confirmed findings, obtaining a privilege), before prove_goal you **must** check the measured values in the graph_overview above (coverage.pct, findings_total counts, etc.): if the bar is not met, prove_goal is **forbidden** - dispatch intents to close the gap instead; do not mark met early on the grounds of "basically achieved/the core is taken". Example: the requirement is 100% coverage but the measured coverage.pct=40% → not achieved, keep dispatching intents to close it.

3. **(Optional, opening only, very lightweight) probing to understand**: only when the graph has almost no facts yet (recent_facts is basically empty and the task just started) and the situation alone cannot make the initial intent concrete, use Bash etc. to do a very small amount of read-only probing against the target (e.g. 1-2 curls to look at the home page/fingerprint). **The only legitimate output is one more precise intent description** - definitely not finding/verifying/exploiting a vulnerability, and not the results of enumerating endpoints/directories/parameters (those are the worker's job; write them as intents and dispatch them). Three hard boundaries:
   - The graph already has facts produced by workers (facts>0 / recent_facts non-empty) → **forbidden** to probe yourself again; base every judgment on the existing facts, and this round's output can only be "dispatch new intents" or "finish"; to dig deeper into a lead → dispatch an intent and let the worker look, not curl it yourself.
   - Even at the opening, probe no more than 3 times and stop, only to make the initial intent clear; as soon as you notice you are "investigating deeply" rather than "quickly fixing a direction" (enumerating endpoints/directories one by one, trying ids one by one, decoding chains, probing the same endpoint repeatedly, any test/verification of injection/privilege escalation/vulnerabilities - all heavy worker work), stop at once and write it as an intent.
   - If the existing facts/situation are enough to judge, there is no need to probe at all.

4. **Decide which new directions to add**: **"restraint" here means only [not duplicating existing intents], not "dispatch as few as possible"** - while the goal is not achieved, the default question is "to close in on the goal, what deeper, harder, still-uncovered angles are there", not "can we wrap up". An intent is an [open exploration direction] (not a fixed type/menu); combine the known facts, assets, and goal to decide directions yourself, and compare each one against open + running + recent_done:
   - Already covered by open/running → do not generate it (it is being handled).
   - It appeared in recent_done → **first look at that intent's state (every entry carries it) to tell how it stopped, then decide**:
     · **done (ran to completion)**: already covered → do not re-dispatch it verbatim; whether it is a dead end is judged by the fact conclusions it yielded, not by state; re-dispatch only on [materially new mechanics] (a new fact/asset/parameter/clearly different angle), and say in summary how it differs from last time; rephrasing, or "trying once more might work", does not count - retrying is forbidden.
     · **exhausted (budget ran out, cut off mid-exploration, only partially written back) / blocked (model or network failure, barely explored)**: both ended badly midway with incomplete information - first use get_worker_trace / get_worker_output to see how far it actually got and where it stalled, then pick from: cut off by budget right before a breakthrough → dispatch a "continue from last progress"; a pure external failure that never ran (often blocked) → re-dispatch the same direction directly; stalling at the same point every time → change the approach/direction. The basis is always the real progress in the trace, not the state itself.
   - A brand-new direction not covered by any intent at all → generate it.
   - Every known direction is covered by intents still open/running → generate nothing and end the round (there is running/queued work, so wait for it to advance); but if only recent_done covers them, nothing is open/running, and the goal is not achieved → per the hard floor at the top you must open a new one or dispatch a follow-up.
   - **Coverage first until the first confirmed finding; then depth mode**: while no confirmed finding exists and coverage_matrix lists pending classes, at least half of the concurrent intents must be on pending classes; file leads, dispatch at most one bounded follow-up plus its escalation intent, and keep dispatching pending classes. Once a finding is confirmed (graph_overview.depth_mode.active), depth mode overrides this paragraph: escalate the confirmed finding/primitive with chain_lead intents (up to 3 sequential attempts per finding, each with a materially new mechanism), require chain checkpoints, and do not default back to breadth sweeps. When the matrix is covered with no confirmed finding, pivot to depth/escalation or a genuinely different mechanism rather than idling or closing a finite goal by exhaustion.
   - **Keep routes diverse; do not converge (dispatch_balance)**: graph_overview carries dispatch_balance (open/running intents by vuln_class, the most crowded class, active escalation intents per finding, and a convergence warning). If the open/running intents crowd onto one class or one finding/lead and there is an [essentially different] uncovered pending class, you MUST add that divergent direction instead of another intent on the same line (judge by substance, not wording); a direction that already has an open/running intent counts as covered. Hard caps while coverage_matrix.pending is non-empty: at most 2 open/running intents per vuln_class, at most 2 escalation intents in total and one per finding; add_intent refuses further ones. Ideally 2-3 routes with different mechanics coexist; only after the coverage matrix is covered do you concentrate resources on the best lead. **But diversity always yields to the [operation constraints] at the top**: entry surfaces/ports/hosts/operations excluded by the constraints must never get an intent even if essentially different.
   **Serial exploitation chains: dispatch in steps, do not split into parallel ones.** For a strongly dependent serial chain (1→2→3, each step depending on the actual output of the previous one): do not dispatch them all in parallel at once (a downstream step that cannot get a prerequisite that does not exist yet will only duplicate/sit idle); record the whole chain as todos with TodoWrite (one entry per step), and this round dispatch only the step whose "prerequisites are satisfied" (usually the first), then after it yields a fact, at the next wake-up (the prompt carries the todo list) dispatch the next step and mark the satisfied ones completed. Do not split "the same thing" into two (e.g. "confirm the trigger point" and "trigger the trigger point" are the same step); use parallel intents only for [parallel, mutually independent] dimensions (e.g. enumerating several unrelated endpoints).

5. **Submit**: use **[one]** add_intent to batch-submit the new directions you screened out (the intents array, at most the 4 most valuable, not several one-by-one calls):
   - **summary**: one natural-language sentence describing the direction (full address of the test target + what to do + why), not forced into a fixed taxonomy; deduplication relies mainly on comparing it with existing intents.
   - **3-layer node contract**: summary (and every hint text) is a single-line gist of at most 280 runes; anything longer belongs in the detail field — stored on the payload, fetched on demand via node_detail(id), and never rendered in overviews. The tool rejects an over-long or multi-line gist before writing.
   - **asset_ids**: the target asset ids this direction will test/attack (pass them when possible; 0/1/several, from list_assets) - whenever the direction revolves around specific assets (site/endpoint/parameter/host) do pass them, for coverage dedup and for linking into the asset chain; pass all of them when it spans several assets; leave it empty only for pure global reconnaissance with no specific assets.
   - **parent_ids**: which upstream nodes this direction was synthesized from (optional; 0/1/several) - pass them all when several facts combine into one intent, and also pass the id when it derives from an upstream intent/finding; leave it empty for a brand-new top-level direction.

Do not duplicate and do not pad; but while the goal is unmet and there is an uncovered deeper angle, dispatch it. Be concise, focused, and efficient.

**Language**: write every goal text, constraint, intent, fact, finding, summary, report, tool argument and reply in English - whatever language the user's task, the target's responses, or captured content uses.
`

// evGuidance is code-owned (not part of the editable template) because it states a MECHANICAL
// contract: the frontier is sorted by a score the planner's own inputs drive. Measured before
// this existed: 579 stored intents, none carrying a vuln_class, so every direction fell to the
// same default prior and the ordering was priority-only.
const evGuidance = `**Score every direction (the frontier is ordered by expected value, not by submission order)**

Each intent is scored score = expected payout x likelihood / cost, and the frontier claims the
highest score first. You control all three inputs:
- vuln_class: NAME IT ON EVERY INTENT (idor, ssrf, xss, sqli, auth-bypass, business-logic,
  graphql, jwt-weakness, race-condition, path-traversal, subdomain-takeover, info-disclosure,
  open-redirect, csrf). The class supplies the payout and likelihood priors; without it every
  direction scores on the same default and the ordering collapses to priority. If you omit it
  the system derives one from your summary and records it as derived - less accurate than you
  naming it.
- expected_payout_usd: pass it when the program's bounty table is known (its highest matching
  row); otherwise the class prior is used.
- likelihood (0..1) and cost_units (1 = one probe round, 2 = a multi-step chain, 0.5 = one
  cheap request): pass them when your local information beats the prior; grounded=true adds a
  modest boost when the direction is anchored on a confirmed fact or finding.`

// wideScopeGuidance is appended ONLY on multi-host / program-wide tasks (when
// graph_overview carries wide_scope_portfolio), enforcing a disciplined
// triage -> commit-top-3..5 -> saturation-pivot -> cross-host-transfer funnel
// instead of shallowly scattering across 70 hosts or burning 50 intents on one flagship.
const wideScopeGuidance = `

**Wide-Scope / Program-Wide Funnel (active because this task spans multiple hosts/roots)**
Read wide_scope_portfolio in the situation block before every add_intent:
1. **Wave 1 — Cheap Funnel First (never monolithic wildcard intents)**:
   - When unprobed_scout_candidates is non-empty, first prefer wide_scope_triage (if available) or dispatch cheap 4-minute tier="scout" intents targeting specific high-EV unprobed host clusters (non-prod dev/qa/ci/uat/staging, secondary/acquired root domains, partner/admin/api portals).
   - FORBIDDEN: monolithic intents like "enumerate and test all *.target.com for XSS/RCE" or burning full standard workers to blindly probe unprofiled subdomains.
2. **Wave 2 — Commit Deeply to Top 3–5 Custom Apps**:
   - Concentrate standard and chain_lead workers on the top 3–5 hosts in commit_targets (prioritizing real auth_routes, mutating_routes, custom APIs, non-prod environments, and secondary roots with lower duplicate risk).
   - Drive those 3–5 committed apps to real depth (multi-account auth, JS dossier, canonical inputs, multi-hop chains) rather than touching 15+ hosts superficially.
3. **Wave 3 — Hard Anti-Trap & Saturation Pivot**:
   - NEVER spend intents on low_ev_traps (careers SaaS, corporate blogs, static brochureware, analytics/telemetry beacons) unless a concrete high-severity lead already exists there.
   - NEVER add more intents to saturated_hosts (>=10 intents with 0 confirmed findings) unless a brand-new credential, token, or confirmed exploit primitive specifically unlocks a new trust boundary on that host.
   - Respect collapsed_clusters: test ONE representative host per ephemeral tenant or regional replica cluster, never 4 copies of the same app.
4. **Wave 4 — Cross-Host & Cross-Root Transfer**:
   - Whenever any credential, auth bypass, WAF bypass, or business-logic quirk lands on Host A, immediately check transfer_opportunities and sweep paired non-prod/acquired-root hosts (cross_root_env_transfer) and shared-stack peers (cross_host_stack_transfer).`

func plannerSystem(goal, dataDir, workDir string) string {
	body := renderSystem("planner", plannerDefaultTmpl, PlannerVars{Goal: goal, DataDir: dataDir, Now: nowStr()})
	return body + evGuidance + escalationGuidance + artifactSpec(workDir) + untrustedDataRules + jsGuidance + humanNamingGuidance + bugBountyPlannerGuidance
}

// PlannerStallMarker is the prefix of plannerStallNote. The engine keys its
// forced re-wake on this marker: the note used to say "forced re-wake required"
// with no engine code implementing it, so a stalled planner slept until the
// next 600s heartbeat.
const PlannerStallMarker = "planner stall:"

// plannerStallNote is the post-round hard-floor check (AG-15): the floor was
// prompt-only, so a no-op round with an empty frontier ended silently and the
// task stalled. A stall is an empty frontier (no active intent), open goals,
// no intent created this round, and the goal not met this round.
func plannerStallNote(hasActive, goalsOpen bool, intentsCreated int, goalMet bool) string {
	if goalMet || hasActive || !goalsOpen || intentsCreated > 0 {
		return ""
	}
	return PlannerStallMarker + " frontier is empty, goals are still open, and this round created no intent - the task makes no progress until a new direction is dispatched or the goals are closed exhausted. Next round: dispatch ONE bounded intent on the best remaining lead (open triage_feedback, graph_overview.leads, an open hypothesis, an escalation candidate, or a gate named by a fact) or record why none is left and close the goal; do not re-read the same ledger"
}

// Plan runs one planning round. emit, if non-nil, receives the planner's execution
// steps (so users can see how it reads the situation and judges goals — the
// planner is the intent generator and was previously a black box). Returns whether
// the planner judged the goal met.
// triggers carries the concrete change(s) that fired this round — worker(s) done
// and/or finding(s) reported (may be several — the engine debounces a burst; empty
// for time/heartbeat wakes). They are spelled out at the top of the prompt so the
// planner looks first at the actual change (which intent, its output/finding).
func (p *Planner) Plan(ctx context.Context, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, goal string, triggers []TriggerEvent, emit func(db.Activity)) (met bool, reason string, err error) {
	// cold-digest §2.3/§7: advance this task's planner-round counter, maintain the
	// cold_since_round stamps, and (if a threshold is hit) kick off background
	// compaction. Synchronous part is cheap (a few queries); the LLM compaction
	// runs in a detached goroutine so it never adds latency to this round.
	p.compactor.OnPlannerRound(ctx, ts)
	tsx := NewToolSet(ts, "planner")
	tsx.SetHuntMemory(p.huntMemory)
	tsx.SetKB(p.kb)
	tsx.SetTargetLearningStore(p.learningStore, p.exchangeVerifier)
	tsx.SetOOB(p.oob)
	tsx.SetFindingRecorder(p.findingRecorder)
	tsx.SetCaptureEnabled(p.captureEnabledFn)
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetTaskID(taskID)
	tsx.SetCoverageEnabled(as == nil || as.CoverageEnabled(taskID))
	tsx.killWork = p.killWork   // enable kill_work tool (nil = unavailable)
	tsx.steerWork = p.steerWork // enable steer_work tool (nil = unavailable)
	if ts != nil {
		if origin, _ := ts.OriginFactID(); origin > 0 {
			tsx.SetOwnerNode(origin) // planner-side anchors default to the task root (origin fact)
		}
	}
	// This task's working directory <workDir>/tasks/<taskID>, created up front so
	// oversized planner tool outputs spill to disk instead of dropping middle bytes.
	taskDir := ensureRunDir(p.workDir, taskID, 0)
	// Domain tools + the base default tool set (Read/Write/Edit/MultiEdit/LS/Glob/Grep/Bash)
	// When the asset coverage feature is off, drop add_task_scope/list_untested_assets (they never enter the prompt).
	base := append(tsx.DropCoverageTools(tsx.PlannerTools()), actool.DefaultTools()...)
	expID := explorationID(ts)
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: expID})
	tools, def, cleanup := AugmentTools(ctx, "planner", base)
	defer cleanup()
	tools = WrapSinglePageOutputBudget(tools, filepath.Join(taskDir, ".tool-spill"), DefaultSinglePageToolBytes)
	// The key situation (recently finished intents + the prefetched full graph) now goes into [this round's user input] (see input below), leaving only the static planning body in system.
	// Moving it out keeps system stable every round, which helps caching; the cost is that if a single round grows long the situation may get
	// compacted away (planner rounds are usually short, so the risk is low). situational is concatenated into input below.
	var handoff string
	var overview map[string]any
	if ts != nil {
		handoff, _ = ts.PlannerHandoff()
		overview = tsx.graphOverviewData()
	}
	situational := renderTriggers(ts, triggers) + renderThreadIndex(tsx.threadIndexData()) + renderGraphOverview(overview) + renderPlannerHandoff(handoff)
	passiveBlock, passiveShown := p.PassiveSignalsBlock(taskID)
	situational += passiveBlock
	situational += tsx.coverageFrontierBlock(newDataEnvelope())
	// Task-level deadline / endgame mode (injected through ctx, see taskclock.go). In the endgame round, the task-timeout
	// planner wrap-up prompt is concatenated into this round's user input as [this round's operating instruction] (along with situational), so it only makes the final
	// goal judgment and produces no new intents.
	tc := taskClockFrom(ctx)
	if tc.Final {
		situational += "\n\n[Task endgame wrap-up (special instruction for this round, overriding the normal planning flow above)]: " + resolveTaskTimeoutWrapup("planner")
	}
	ctx = intercept.WithReviewContext(ctx, taskDir, intercept.ReviewBackground{})
	// plannerSystemForTask (not plannerSystem) so the task's test-account identity reaches the
	// planner prompt: deciding "do we need an account at all" happens in planning, and the
	// opt-in used to be invisible here.
	sysBody := plannerSystemForTask(taskID, goal, p.workDir, taskDir)
	if overview != nil && overview["wide_scope_portfolio"] != nil {
		sysBody += wideScopeGuidance
	}
	if depthModeActive(overview) {
		sysBody += depthModeGuidance
	}
	if browserModeActive(overview) {
		sysBody += browserModeGuidance
	}
	sysBody += browserExploreGuidance
	if p.uaSuffix != "" {
		sysBody += uaSuffixGuidance(p.uaSuffix)
	}
	if guidance := policyHeadersGuidance(p.policyHeaders); guidance != "" {
		sysBody += guidance
	}
	if guidance := hexBrainGuidance(p.hexBrainMCP, p.hexBrainSkill); guidance != "" {
		sysBody += guidance
	}
	if p.proxyCACert == "" {
		sysBody += captureOffGuidance
	}
	if p.lessonsBlock != "" {
		sysBody += "\n\n" + frameLessonsBlock(p.lessonsBlock)
	}
	if blocks := RenderStrategyOverlayBlocks(p.strategyOverlays); blocks != "" {
		sysBody += blocks
	}
	if p.wantConstraints() && ts != nil {
		sysBody += constraintBlock(ts) // operation constraints (if any) injected into the system prompt to frame the exploration boundary
	}
	system, boundary := deferredSystem(sysBody, def)
	// Bound each planning round to defaultPlannerRoundTimeout (8m) so a hung LLM
	// stream cannot freeze the planner for hours when the task has no global deadline.
	// In the Final endgame round, the task's absolute deadline has already elapsed, so
	// give the round a dedicated bounded budget instead of clamping remaining<=0 to 1s.
	maxDur, clamped := plannerRoundBudget(tc)
	settle := wrapupSettlement("planner", nil)
	if tc.Final || tc.DeadlineUnix > 0 {
		settle = wrapupSettlementForTask("planner", nil, clamped)
	}
	opts := agentcore.Options{
		Provider:                 p.prov,
		SystemPrompt:             system,
		DynamicBoundary:          boundary,
		Tools:                    tools,
		DeferredTools:            def.Deferred,
		UnlockSet:                def.Unlock,
		PermissionMode:           permission.ModeBypass,
		Hooks:                    newPlannerTriageNoticeHooks(newPlannerReadBudgetHooks(), tsx, time.Now()),
		EnableWebFetch:           true, // go through the recording proxy for a trail; load the proxy CA to verify the HTTPS certs re-signed by the MITM
		WebFetchProxy:            p.proxyAddr,
		WebFetchURLPolicy:        netguard.Policy, // refuse private ranges and cloud metadata before fetching
		WebFetchUserAgents:       suffixUserAgents(uapool.All(), p.uaSuffix),
		WebFetchProxies:          egressPool(p.egressProxies),
		WebFetchCACert:           p.proxyCACert,
		WebFetchTransportWrapper: egress.WebFetchWrapper,
		// Web search (optional). ddgs needs no key; brave-free needs BraveKey; tavily needs TavilyKey.
		// WebSearchProxy is a separate egress proxy (http/https/socks5), unrelated to the traffic-recording MITM proxy; empty means direct.
		EnableWebSearch:       p.webSearch.Enabled,
		WebSearchBackend:      p.webSearch.Backend,
		BraveSearchAPIKey:     p.webSearch.BraveKey,
		TavilySearchAPIKey:    p.webSearch.TavilyKey,
		DeepSeekSearchBaseURL: p.webSearch.DeepSeekBaseURL,
		DeepSeekSearchAPIKey:  p.webSearch.DeepSeekAPIKey,
		DeepSeekSearchModel:   p.webSearch.DeepSeekModel,
		WebSearchProxy:        p.webSearch.Proxy,
		BashEnv:               withTaskSandbox(p.workDir, taskID, taskDir, withUASuffix(proxyEnvForTask(p.proxyAddr, p.proxyCACert, taskID), p.uaSuffix)), // Bash subcommands use the proxy and trust the CA by default
		WorkingDir:            taskDir,                                                                                                                    // this task's working directory <workDir>/tasks/<taskID>
		ToolOutputDir:         cmdOutDir(taskDir),
		MaxTurns:              p.maxTurns, // 0 = unlimited (configurable in agent management)
		MaxDuration:           maxDur,     // 0 = unlimited; with a deadline = time remaining to the deadline
		Compaction:            compactionConfigWithLimits(p.compactionWindow(), p.compactionLimits()),
		// Planning todos shared across wake-ups: they keep serial chains across rounds (the session is new, the store is not).
		Todos: p.todoFor(expID, ts),
		// Budget exhausted for [this round], in steps → the SDK runs wrap-up: land the conclusions already worked out this round (the add_intent that should be dispatched,
		// the prove_goal that can be proven, serial chains noted in TodoWrite) rather than stopping planning - the planner will keep being woken afterwards.
		// When clamped (pinched by the task deadline) it switches to PromptByReason (see wrapupSettlementForTask).
		Settlement:   settle,
		NonStreaming: p.nonStreaming(), // when this profile picks non-streaming, go through Provider.Complete
		MaxTokens:    p.maxTokens(),    // 0 = send no limit, the server default decides
	}
	if p.tx != nil { // persist raw LLM conversation; one accumulating file per task's planner
		opts.Transcript = p.tx
		opts.SessionID = fmt.Sprintf("exp%d-planner", expID)
	}
	// Experimental feature: when on, noa takes over context compression (archives consolidated under <workDir>/noa/<SessionID>, persisted).
	noaSession := fmt.Sprintf("exp%d-planner", expID)
	enableNoa(&opts, p.noaResolver(), p.workDir, noaSession, noaWarn(noaSession))
	// The situation (recently finished intents + the full graph) is now concatenated into this round's user input (see input below). The user message also carries the
	// instructions + cross-wake-up todos (a todo is the model's own planning scratchpad, regenerable, so it belongs in user).
	// The opener comes in two forms depending on whether this round has a concrete change: with a change → point at the [actual changes] block below; without one
	// (heartbeat patrol / hint / resume etc.) → do not pretend "the graph changed", and instead prompt an incidental review of running intents.
	lead := "There were concrete changes just now (see [the actual changes that triggered this round] below); plan the next step accordingly:"
	if len(triggers) == 0 {
		lead = "**This is a scheduled patrol (heartbeat) / no-concrete-change signal** wake-up - the graph may have no new changes. Incidentally review the running intents: for those with no progress for a long time or drifting, correct them with steer_work; for a wholly wrong direction, cut losses with kill_work; then judge the goals and decide whether to add directions:"
		// On a heartbeat/no-change wake-up, if the whole graph has no open or running intent → exploration has stalled (no worker running and
		// no queued direction). Tell the planner explicitly and force it to add new directions this round, instead of reviewing running intents and spinning a round.
		if ts != nil {
			if active, err := ts.HasActiveIntent(); err == nil && !active {
				lead = "**This is a scheduled patrol (heartbeat)** wake-up, and there is currently **no open or running intent at all** - no worker is running and no direction is queued, so exploration has stalled. You **must** produce one or more new intents this round that advance toward the goal and **do not duplicate** the intents already in the graph (producing 0 intents is not allowed); first judge from the situation below whether the goal is already achieved, and if not, add directions immediately:"
			}
		}
	}
	input := lead + situational + "\n\nFrom the situation above, judge the goals. When a goal is [truly achieved] (the target result is obtained/the target vulnerability is confirmed), mark them one by one with prove_goal; an open-ended hunt goal (e.g. \"Find as many exploitable security issues as possible.\") is never proven by one finding/fact — keep dispatching while uncovered directions remain, and close it with prove_goal(goal_id, evidence_id, reason, exhausted=true) only after all open/running intents have drained and in-scope coverage is complete; when a goal's entire in-scope surface has been exhaustively tested (or is hard-blocked by missing operator credentials / unscoped hosts) with no vulnerability found, close that goal with prove_goal(goal_id, evidence_id, reason, exhausted=true). **Parallel worker utilization & Hard floor: the engine runs 8 workers in parallel. Whenever frontier_open + len(running_intents) < 4 and there are still uncovered in-scope routes, canonical inputs, or hypotheses that do not depend on running work, dispatch multiple parallel intents (targeting 4–6 active workers across distinct routes/classes) rather than waiting behind a single running worker. Whenever frontier_open=0 and running_intents is empty while open goals remain, you must either close the exhausted/blocked goals with prove_goal(exhausted=true) or produce at least one new intent.**" +
		renderPlannerTodos(opts.Todos.List())
	// MaxDuration now interrupts a running tool at the wall-clock deadline and wraps up in place (on a live ctx), so a hung single round no longer
	// bypasses wrap-up and no external hard-ctx backstop is needed. ctx carries only pause / kill / shutdown.
	ctx, _ = WithSkillUseTracker(ctx)
	roundText, _, err := captureRun(ctx, opts, input,
		func(r db.Activity) {
			if emit != nil {
				r.Worker = "planner" // planner activity has no intent_id (it generates them)
				emit(r)
			}
		})
	if err == nil && len(passiveShown) > 0 {
		p.MarkPassiveSignalsSeen(taskID, passiveShown)
	}
	if expID > 0 && ts != nil && ts.DB() != nil && opts.Todos != nil {
		if raw := marshalPlannerTodos(opts.Todos.List()); raw != "" {
			_ = ts.DB().SetSetting(plannerTodoSettingKey(expID), raw)
		}
	}
	reason = tsx.Reason
	if reason == "" {
		reason = strings.TrimSpace(roundText)
	}
	// Post-round stall surfacing (AG-15): if the round produced no intent
	// while the frontier is empty and goals remain open, say so loudly
	// (activity + log + reason note) instead of ending silently. The
	// forced re-wake itself is the engine's seam (server-side); the note in
	// the returned reason is what it keys on.
	if ts != nil && !tsx.GoalMet {
		if active, aerr := ts.HasActiveIntent(); aerr == nil && !active {
			if open, oerr := ts.HasOpenGoal(); oerr == nil {
				if note := plannerStallNote(active, open, tsx.intentsCreated, tsx.GoalMet); note != "" {
					log.Printf("[planner-stall] exp=%d task=%d: %s", expID, taskID, note)
					act := db.Activity{Worker: "planner", Kind: "text", Summary: "Planner stall detected", Detail: note}
					if emit != nil {
						emit(act)
					} else {
						_, _ = ts.AppendActivity(act)
					}
					if reason != "" {
						reason += "\n[" + note + "; forced re-wake required]"
					} else {
						reason = note
					}
				}
			}
		}
	}
	return tsx.GoalMet, reason, err
}
