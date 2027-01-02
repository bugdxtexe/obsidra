package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	acperm "obsidra-sdk/permission"
	actool "obsidra-sdk/tool"
	"obsidra/db"
	"obsidra/honeydetect"
)

// compactIntents distills intents to {id, summary, state, asset_ids, parents,
// yields} so the planner sees both the direction and its LINEAGE — parents (the
// upstream nodes it derived from: facts/intents/findings) and yields (the facts/
// findings it produced) — without pulling full payloads. parentsOf/yieldsOf are
// built from the exploration edges in graph_overview.
func compactIntents(ns []*db.Node, parentsOf, yieldsOf map[int64][]int64) []map[string]any {
	out := make([]map[string]any, 0, len(ns))
	for _, n := range ns {
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		m := map[string]any{"id": n.ID, "summary": p["summary"], "state": n.State}
		// Ordering and recovery state the planner needs to manage the frontier:
		// priority (a directive band), origin (planner/human/dreamer), the typed
		// blocked_reason (why an intent stopped/exhausted), and the dreamer kind.
		if n.Priority != 0 {
			m["priority"] = n.Priority
		}
		if n.Origin != "" {
			m["origin"] = n.Origin
		}
		if n.BlockedReason != "" {
			m["blocked_reason"] = n.BlockedReason
		}
		if dk, ok := p["dreamer_kind"].(string); ok && dk != "" {
			m["dreamer_kind"] = dk
		}
		// The frontier is ordered by expected value, so the number that decided the order
		// must be visible: otherwise the planner cannot tell why its "important" direction
		// is below another, and cannot correct a bad estimate.
		if ev, ok := p["ev"].(map[string]any); ok {
			m["ev"] = map[string]any{
				"score": ev["score"], "class": ev["class"],
				"payout_usd": ev["payout_usd"], "likelihood": ev["likelihood"],
			}
		}
		if n.Inherited {
			m["source_task_id"] = n.SourceTaskID
			m["inherited"] = true
		}
		// asset_ids is the structured "which assets this direction covers" signal for
		// dedup; fall back to legacy payload keys (target_ids plural, then target_id
		// single) so intents stored before the rename still surface their anchors.
		if tg, ok := p["asset_ids"]; ok && tg != nil {
			m["asset_ids"] = tg
		} else if tg, ok := p["target_ids"]; ok && tg != nil {
			m["asset_ids"] = tg
		} else if tg, ok := p["target_id"]; ok && tg != nil && tg != "" {
			m["asset_ids"] = []any{tg}
		}
		if ps := parentsOf[n.ID]; len(ps) > 0 {
			m["parents"] = ps // upstream: which nodes this intent derived from (several facts can jointly produce one intent)
		}
		if ys := yieldsOf[n.ID]; len(ys) > 0 {
			m["yields"] = ys // downstream: which facts/findings this intent produced
		}
		out = append(out, m)
	}
	return out
}

// ToolSet exposes the PG-backed dual graph (asset + exploration) to an LLM agent.
// One ToolSet is created per planner/worker run; per-run signals live here.
type ToolSet struct {
	findingRecorder FindingRecorder
	// findingExchangeReader is the report-time impact oracle seam. Nil falls
	// back to a FindingRecorder implementing FindingExchangeReader, then to the
	// evidence store's capture traffic.
	findingExchangeReader FindingExchangeReader
	// captureEnabledFn reports whether traffic capture is on for this run.
	// Nil means "unknown" and is treated as enabled (permissive back-compat
	// for bare tool sets); the server wires the real capture state so
	// capture-off HTTP findings downgrade instead of filing confirmed (AG-15).
	captureEnabledFn func() bool
	// trafficURLResolver maps a traffic/exchange ID to its captured URL
	// (the AG-4 proof-role seam). Nil = unresolved: fingerprinting falls
	// back to the last-URL-in-prose heuristic. Wired by the server lane via
	// SetTrafficURLResolver; agent code never reads the traffic store
	// directly.
	trafficURLResolver func(id string) (string, bool)
	// trafficStatsFn, when wired by the server lane, returns the run's HTTP
	// traffic totals (status classes, 404 share) and state_drift rows from the
	// traffic store for one task. Nil = the http_traffic block is omitted.
	trafficStatsFn func(taskID int64) (map[string]any, error)
	// visionAnalyze, when set, lets the model read a screenshot: it returns a text summary
	// from a separate vision profile, so image bytes never enter the main model history.
	visionAnalyze func(ctx context.Context, imagePath, question string) (string, error)
	as            *db.AssetStore   // asset store (optional; nil = asset tools not available)
	cs            *db.CompanyStore // company store (optional)
	ts            *db.ExplorationStore
	worker        string
	taskID        int64 // PG tasks.id; 0 when unknown (tests / orchestrator cross-task reads)
	// coverageDisabled mirrors tasks.coverage_enabled=false. Stored inverted so the
	// zero value (all existing ToolSet constructions) means ENABLED — matching the
	// DB default (true). When true: graphOverviewData drops the coverage block, the
	// auto-scope hook (insertAssets) is skipped, and add_task_scope/list_untested_assets
	// are filtered out of the agent's tool list. The scope field stays regardless.
	coverageDisabled bool
	// Completion-gate data-source seams (AG-3). Nil in production, where the
	// helpers below read the real stores; tests inject erroring fakes to pin
	// the fail-closed behavior. A nil seam with no backing store is an error,
	// never a silent zero.
	countOpenIntentsFn    func() (int, error)
	countRunningIntentsFn func() (int, error)
	taskCoverageFn        func() (*db.Coverage, error)
	stuckHighFn           func() ([]db.StuckFinding, error)
	listGoalsFn           func() ([]*db.Node, error)
	// oob is the out-of-band collaborator; nil = the OOB tools are not offered.
	oob OOBCollaborator
	// huntMemory is cross-task memory; nil = the hunt_memory tool is not offered.
	huntMemory HuntMemoryStore
	// kb is the experiential playbook KB; nil = kb tools are not offered.
	kb KBStore
	// legislationPreviewed records proposal ids whose complete draft (detail,
	// commands, tags, basis) was shown to this run via legislation_preview, with
	// the digest of that draft. legislation_apply refuses blind/stale drafts and
	// is only offered to the owner-facing agent role (F-L06).
	legislationPreviewMu sync.Mutex
	legislationPreviewed map[int64]string
	// visibleSkillsFn resolves the skill directories this bundle may auto-route
	// (nil = unrestricted catalog for legacy callers). Used by feedback-aware
	// skill selection; visibility is a hard pre-filter.
	visibleSkillsFn func() map[string]bool
	// learningStore is evidence-gated expiring target memory; nil = learning tools not offered.
	learningStore    TargetLearningStore
	exchangeVerifier ExchangeVerifier
	// Goal-proof provenance seams (P1-15, ARTEX port). trafficProofChecker
	// verifies a bound traffic_ref exists in the live capture store during
	// prove_goal; returning an error fails closed. Nil falls back to
	// trafficURLResolver; both nil means verification is unavailable.
	// provenanceActivityFn and boundTrafficLoaderFn are AG-3-style test
	// seams: nil in production, where the helpers in goalproof.go read the
	// real stores.
	trafficProofChecker  func(ctx context.Context, trafficID string) (bool, error)
	provenanceActivityFn func(activityID int64) (kind, detail string, found bool, err error)
	boundTrafficLoaderFn func(ctx context.Context, nodeID int64) (snaps []boundTrafficSnapshot, hosts, roots []string, hasBindings bool, err error)
	// ownerNode is the exploration node that writes attach to: assets this run
	// touches get anchored to it as lineage/provenance (NOT visibility — the asset
	// graph is global and shared). Worker = its claimed intent; planner = begin root.
	ownerNode int64
	GoalMet   bool
	Reason    string
	writes    WriteCounts
	// intentsCreated counts successful add_intent writes this run, for the
	// planner post-round stall check (AG-15).
	intentsCreated int
	// killWork, if set, terminates a running work by intent id (engine callback,
	// wired by the planner). nil = the kill_work tool reports unavailable.
	killWork func(intentID int64) error
	// steerWork, if set, queues a mid-run course-correction for the work running an
	// intent id (engine callback, wired by the planner): the worker injects it before
	// its next tool call and re-plans, without being killed. nil = tool unavailable.
	steerWork func(intentID int64, msg string) error
	// enrich, if set, receives async auto-completion triggers (DNS resolve for a
	// domain, HTTP probe for a site). nil = no engine enrichment.
	enrich EnrichTrigger
	// notify, if set, wakes the task's planner after a graph change that should be
	// re-planned promptly (currently: a new hint). nil = no wake (the hint is still
	// stored and read on the next round triggered by other events). debounced.
	notify func()
	// notifyFinding, if set, wakes the task's planner when this run reports a finding,
	// carrying (intentID, summary) so the round can spell out which intent found what.
	// Wired for workers; nil elsewhere → falls back to notify (bare wake).
	notifyFinding func(intentID int64, summary string)
	// resumeTask, if set, revives the task after a graph change that should make a
	// stopped task run again (currently: set_goals adds a goal). It flips a terminal/
	// paused task back to running and (re)starts the engine loops — a plain notify()
	// can't, because the planner's terminal gate swallows wakes. Wired ONLY for the
	// main agent (human steering); nil for the goals decomposer and workers.
	resumeTask func()
	// notifyGoal, if set, wakes the planner AND records ONE "the human added N goals: ..." trigger
	// for a whole set_goals call (batch-aware — one call, one trigger, not one per goal)
	// so the next round spells out the added goals (instead of the planner having to
	// spot new open goals in the overview). Wired ONLY for the main agent; nil for the
	// goals decomposer (round-0 has no running planner to inform) and workers → those
	// fall back to the bare notify.
	notifyGoal func(texts []string)
	// notifyHint, if set, wakes the planner AND records ONE "the human added N strategic hints: ..."
	// trigger for a whole add_hint call (batch-aware — one call, one trigger) so the next
	// round is told the round was fired by a new hint and spells the hint out, instead of
	// the planner having to spot it folded into the graph overview. Wired for the main
	// agent + cross-task orchestration; nil elsewhere → falls back to the bare notify.
	notifyHint func(texts []string)
	// workBase is the data directory the run directories live in. ingest_bbot
	// opens its file through the run's working directory below it; empty = the
	// tool refuses every path.
	workBase string
	// expOnly tracks domain tools built via readExpTool / writeExpTool that
	// unconditionally require a non-nil ExplorationStore.
	expOnlyMu sync.RWMutex
	expOnly   map[string]bool
}

// SetNotifyGoal wires the goal-add trigger callback (see ToolSet.notifyGoal). Set only
// by the main-agent chat, so runtime-added goals are announced to the planner by name.
func (t *ToolSet) SetNotifyGoal(fn func([]string)) { t.notifyGoal = fn }

// SetNotifyHint wires the hint-add trigger callback (see ToolSet.notifyHint). Set by
// the main-agent chat and cross-task orchestration, so a runtime-added hint fires a
// planner round announced by name instead of a bare wake.
func (t *ToolSet) SetNotifyHint(fn func([]string)) { t.notifyHint = fn }

// SetResumeTask wires the task-revive callback (see ToolSet.resumeTask). Set only by
// the main-agent chat, so runtime-added goals can pull a finished task back to running.
func (t *ToolSet) SetResumeTask(fn func()) { t.resumeTask = fn }

// SetNotify wires the planner-wake callback (see ToolSet.notify). Set by callers
// that hold the task handle (main-agent chat, cross-task orchestration).
func (t *ToolSet) SetNotify(fn func()) { t.notify = fn }

// SetNotifyFinding wires the finding-wake callback (see ToolSet.notifyFinding).
func (t *ToolSet) SetNotifyFinding(fn func(int64, string)) { t.notifyFinding = fn }

// EnrichTrigger is the enrichment engine seen from the tool layer (see package
// enrich). Kept as an interface here to avoid coupling agent → enrich.
type EnrichTrigger interface {
	ResolveDomain(id int64, host string)
	ProbeSite(id int64, url string)
}

// WriteCounts breaks down what a worker persisted this run, by node kind, so the
// engine can log an accurate "wrote back" summary instead of lumping assets and
// findings under "facts" (record_fact → Facts, insert_assets → Assets,
// report_finding → Findings; each element of a batch counts once).
type WriteCounts struct {
	Facts    int
	Assets   int
	Findings int
}

// Total is every node persisted this run, regardless of kind — the
// "explored but persisted nothing" signal (Total == 0).
func (w WriteCounts) Total() int { return w.Facts + w.Assets + w.Findings }

// String renders the per-kind breakdown for logs, e.g. "facts 1, assets 25, findings 0".
func (w WriteCounts) String() string {
	return fmt.Sprintf("facts %d, assets %d, findings %d", w.Facts, w.Assets, w.Findings)
}

// Writes reports what this run wrote back, split by node kind (so the engine can
// tell "explored but persisted nothing" apart from a completed intent, and log an
// honest breakdown instead of calling assets/findings "facts").
func (t *ToolSet) Writes() WriteCounts { return t.writes }

// SetVisibleSkills wires the bundle's skill visibility resolver. nil keeps the
// legacy unrestricted catalog behavior for callers without a resolver.
func (t *ToolSet) SetVisibleSkills(fn func() map[string]bool) { t.visibleSkillsFn = fn }

func (t *ToolSet) currentVisibleSkills() map[string]bool {
	if t == nil || t.visibleSkillsFn == nil {
		return nil
	}
	return t.visibleSkillsFn()
}

func NewToolSet(ts *db.ExplorationStore, worker string) *ToolSet {
	return &ToolSet{ts: ts, worker: worker, trafficURLResolver: defaultTrafficURLResolver}
}

// defaultTrafficURLResolver is the process-wide traffic-id → URL seam installed
// by the server at startup. Worker/planner ToolSets used to be built without it
// (only the separate task registry received SetTrafficURLResolver), so
// prove_goal failed closed with "traffic capture verification is unavailable"
// on any finding with bound traffic — 193/212 prove_goal calls in one phase.
var defaultTrafficURLResolver func(id string) (string, bool)

// SetDefaultTrafficURLResolver installs the resolver used by every ToolSet
// constructed afterwards (worker, planner, orchestrator). Pass nil to clear.
func SetDefaultTrafficURLResolver(fn func(id string) (string, bool)) {
	defaultTrafficURLResolver = fn
}

// SetVisionAnalyzer wires the image-analysis lane. Without it analyze_image is not offered
// to the model at all, which is the honest state when no vision profile is configured.
func (t *ToolSet) SetVisionAnalyzer(fn func(ctx context.Context, imagePath, question string) (string, error)) {
	t.visionAnalyze = fn
}

// SetTaskID sets the PG task id on this ToolSet so that report_finding can
// dual-write to the standalone findings table (which survives task deletion).
func (t *ToolSet) SetTaskID(id int64) { t.taskID = id }

// SetCoverageEnabled records whether this task has the asset-coverage feature on
// (default enabled). Passing false makes graphOverviewData omit the coverage block
// and DropCoverageTools filter the two coverage-only tools out of the agent's tool
// list. It does NOT stop scope accumulation: insertAssets' auto-scope hook runs
// either way, because task_scope is the task's range boundary (the filter basis for
// asset queries), not merely a coverage denominator.
func (t *ToolSet) SetCoverageEnabled(enabled bool) { t.coverageDisabled = !enabled }

// CoverageDisabled reports whether the coverage feature is off for this task.
func (t *ToolSet) CoverageDisabled() bool { return t.coverageDisabled }

// coverageOnlyTools are the LLM tools that only make sense when asset coverage is
// on. When the feature is off they are filtered out of the agent's tool list so
// they neither pollute the prompt nor let the model build a disabled denominator.
// add_task_scope is deliberately NOT here: task_scope is the task's range boundary
// (the filter basis for asset queries), not merely a coverage denominator, so the
// agents that own scope definition keep it either way — in lockstep with insertAssets'
// auto-scope hook, which also runs regardless of the switch.
var coverageOnlyTools = map[string]bool{"list_untested_assets": true}

// IsCoverageOnlyTool reports whether a domain tool exists only for the asset-coverage
// feature, so a task with coverage disabled must never be handed it (the planner drops
// it from its base list; the server-level injection path must honor the same switch).
func (t *ToolSet) IsCoverageOnlyTool(name string) bool { return coverageOnlyTools[name] }

// DropCoverageTools returns tools with the coverage-only ones removed when this
// task has the feature disabled; otherwise it returns tools unchanged.
func (t *ToolSet) DropCoverageTools(tools []actool.CoreTool) []actool.CoreTool {
	if !t.coverageDisabled {
		return tools
	}
	out := tools[:0:0]
	for _, tool := range tools {
		if coverageOnlyTools[tool.Name()] {
			continue
		}
		out = append(out, tool)
	}
	return out
}

// Cross-task reuse: exported accessors returning the per-task tool logic bound to
// THIS ToolSet's store. Host-side orchestration tools build a ToolSet for an
// arbitrary task, then Call these — so cross-task reads/hint reuse the exact
// same logic as the in-task tools. (readTool ignores ToolContext, so Call(…,nil)
// is safe; add_hint is a writeTool but also doesn't deref the context here.)
func (t *ToolSet) GraphOverviewTool() actool.CoreTool      { return t.graphOverview() }
func (t *ToolSet) ListFindingsTool() actool.CoreTool       { return t.listFindings() }
func (t *ToolSet) GetWorkerTraceTool() actool.CoreTool     { return t.getWorkerTrace() }
func (t *ToolSet) ListWorkerTracesTool() actool.CoreTool   { return t.listWorkerTraces() }
func (t *ToolSet) SearchWorkerTracesTool() actool.CoreTool { return t.searchAllWorkerTraces() }
func (t *ToolSet) NodeDetailTool() actool.CoreTool         { return t.nodeDetail() }
func (t *ToolSet) AddHintTool() actool.CoreTool            { return t.addHint() }

// SetEnrich wires the async enrichment engine (DNS/HTTP auto-completion).
func (t *ToolSet) SetEnrich(e EnrichTrigger) { t.enrich = e }

// SetOwnerNode sets the exploration node that writes anchor to (worker: its
// intent node; planner/main: the begin root). Assets created/referenced while
// ownerNode is set are anchored to it as lineage (not visibility).
func (t *ToolSet) SetOwnerNode(id int64) { t.ownerNode = id }

// runningIntent is the intent this ToolSet works for (the worker's claimed
// intent, set by SetOwnerNode), or 0 when the owner node is not an intent
// (planner: the task root) or unknown. It lets record_fact link a fact to the
// intent the worker is running when the model omits intent_id, so the fact's
// evidence can be tied to that intent's recorded tool_result.
func (t *ToolSet) runningIntent() int64 {
	if t.ts == nil || t.ownerNode <= 0 {
		return 0
	}
	node, err := t.ts.GetNode(t.ownerNode)
	if err != nil || node == nil || node.Kind != db.KindIntent {
		return 0
	}
	return node.ID
}

// SetWorkBase sets the data directory the run directories live in, the base of
// ingest_bbot's confined file read.
func (t *ToolSet) SetWorkBase(base string) { t.workBase = base }

// anchorOwner records a lineage edge from this run's owner node to an asset
// (no-op if unset). Provenance only — the asset graph is global and shared, so
// this no longer affects which assets a task can read.
func (t *ToolSet) anchorOwner(assetID int64) {
	if t.ts != nil && t.ownerNode > 0 && assetID > 0 {
		_ = t.ts.Anchor(t.ownerNode, assetID)
	}
}

// pid parses an id that may arrive as a JSON number or string ("" / 0 → 0).
func pid(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n int64
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		v, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		return v
	}
	return 0
}

// pidList parses a list of ids (number|string), dropping zeros/invalids.
func pidList(raw []json.RawMessage) []int64 {
	var out []int64
	for _, r := range raw {
		if v := pid(r); v > 0 {
			out = append(out, v)
		}
	}
	return out
}

func obj(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}
func str(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }

// num is a numeric schema property, used for percentage quotas.
func num(desc string) map[string]any {
	return map[string]any{"type": "number", "minimum": 0, "maximum": 100, "description": desc}
}
func intp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

// idp is an id-valued parameter: numeric strings are accepted because models
// routinely emit ids as strings and every handler parses them with pid(). A plain
// "integer" type rejected those inputs before the handler ran (observed as
// "invalid tool input: id: expected integer").
func idp(desc string) map[string]any {
	return map[string]any{"type": []any{"integer", "string"}, "description": desc}
}

func readTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

func writeTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

// readExpTool / writeExpTool build a domain tool whose handler dereferences the
// task-bound ExplorationStore. Two ToolSets carry a nil store: the catalog's
// seed-only shell (never called) and the server-level one behind buildDomainReg,
// which the tools table can bind to ANY agent — including ones that never run
// inside a task (auto/pentest/reporter/custom agent/side questions). Refusing there
// keeps a mis-bound tool a bad tool call; without the guard it was a nil deref,
// and tool handlers run on the harness's own goroutine, so the panic is out of
// reach of every recover() in the server and kills the whole process.
func (t *ToolSet) readExpTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	t.markExpOnly(name)
	return readTool(name, desc, schema, t.needExploration(name, run))
}

func (t *ToolSet) writeExpTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	t.markExpOnly(name)
	return writeTool(name, desc, schema, t.needExploration(name, run))
}

func (t *ToolSet) markExpOnly(name string) {
	if t == nil {
		return
	}
	t.expOnlyMu.Lock()
	if t.expOnly == nil {
		t.expOnly = map[string]bool{}
	}
	t.expOnly[name] = true
	t.expOnlyMu.Unlock()
}

// RequiresExploration reports whether a domain tool on this ToolSet requires a
// task-bound ExplorationStore and therefore cannot execute in a task-less context.
func (t *ToolSet) RequiresExploration(name string) bool {
	if t == nil {
		return false
	}
	t.expOnlyMu.RLock()
	defer t.expOnlyMu.RUnlock()
	return t.expOnly[name]
}

// needExploration wraps a handler so it only runs with an exploration store.
// Tools that degrade more usefully than "unavailable" (report_finding points at
// add_task_hint, set_goals/set_constraints at the task itself) keep their own
// bespoke guard instead.
func (t *ToolSet) needExploration(name string, run func(context.Context, json.RawMessage) (actool.Result, error)) func(context.Context, json.RawMessage) (actool.Result, error) {
	return func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if t.ts == nil {
			return actool.Errorf(name + " needs task context (an exploration graph): this agent is not running inside a task, so the task's exploration graph is unavailable and the tool cannot be used. Use it inside a task, or switch to a cross-task read tool that takes a task_id (get_task_node_detail / list_task_findings / get_task_graph etc.)."), nil
		}
		return run(ctx, in)
	}
}

func jsonResult(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

// --- read tools (planner + worker) ---

// honeypotCheck scores a service's honeypot likelihood from features a scan
// already holds, so budget is spent on real targets rather than decoys.
func (t *ToolSet) honeypotCheck() actool.CoreTool {
	return readTool("honeypot_check",
		"Score how likely a service is a honeypot from static features a scan already holds: port, protocol banner or HTTP Server header, HTTP title, body snippet, TLS certificate subject and issuer. Returns JSON with score (0-1), verdict (likely/possible/unlikely) and the matched signatures. A high score is a reason to slow down or move on, not proof.",
		obj(map[string]any{
			"port":         intp("service port"),
			"banner":       str("protocol banner or HTTP Server header"),
			"title":        str("HTTP page title"),
			"body":         str("HTTP body or a snippet of it"),
			"cert_subject": str("TLS certificate subject"),
			"cert_issuer":  str("TLS certificate issuer"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Port        int    `json:"port"`
				Banner      string `json:"banner"`
				Title       string `json:"title"`
				Body        string `json:"body"`
				CertSubject string `json:"cert_subject"`
				CertIssuer  string `json:"cert_issuer"`
			}
			_ = json.Unmarshal(in, &a)
			score, evidence := honeydetect.Evaluate(honeydetect.ServiceView{
				Port: a.Port, Banner: a.Banner, Title: a.Title, Body: a.Body,
				CertSubject: a.CertSubject, CertIssuer: a.CertIssuer,
			})
			verdict := "unlikely"
			switch {
			case score >= 0.8:
				verdict = "likely"
			case score >= 0.5:
				verdict = "possible"
			}
			return jsonResult(map[string]any{"score": score, "verdict": verdict, "evidence": evidence})
		})
}

func (t *ToolSet) graphOverview() actool.CoreTool {
	return t.readExpTool("graph_overview",
		"(exploration chain graph) Distilled exploration situation summary: asset counts, sites without endpoints, frontier, findings, hints (strategic hints from the human/main agent that must be taken into account when generating intents). Call this first when planning.",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			return jsonResult(t.graphOverviewData())
		})
}

// graphOverviewData computes the distilled situational snapshot shared by the
// graph_overview tool and the planner's wake-up prompt (which pre-injects it so
// the model needn't spend a turn calling the tool — every plan round starts with
// an empty context and always needs this first).
func (t *ToolSet) graphOverviewData() map[string]any {
	out := map[string]any{}
	// Authorized scope summary: without it the planner cannot tell "nothing found yet"
	// from "nothing authorized", and burns a posture review re-querying the asset store.
	if t.as != nil {
		if scope, err := t.as.ListTaskScope(t.taskID); err == nil && len(scope) > 0 {
			b, _ := json.Marshal(scope)
			var rows []map[string]any
			_ = json.Unmarshal(b, &rows)
			sample := rows
			if len(sample) > 10 {
				sample = sample[:10]
			}
			out["task_scope"] = map[string]any{
				"total": len(rows), "sample": sample,
				"note": "Authorized scope for this task. Assets are discovery output; an empty asset list does not mean the scope is empty.",
			}
		}
	}
	// Surface access states: a gated gateway/route is evidence, not a dead end. The
	// planner sees the state and the challenge contract so it neither re-probes nor
	// declares the surface absent.
	if t.as != nil {
		if states, total, derr := t.as.SurfaceAccessDigest(t.taskID, 12); derr == nil && total > 0 {
			out["surface_access"] = map[string]any{
				"total":  total,
				"states": states,
				"note":   "Recorded gateway/route access states. gated_subscription/gated_auth = the surface exists but demands the stated challenge (see probe_gateway to record a contract test); forbidden_policy = the edge refuses it; not_routed = no route at that path; reachable = answers. Do not treat these as dead or absent; re-probe only after a state change.",
			}
		}
	}
	// Closed surfaces: the planner sees its own verdict ledger so effort does not drift
	// back into trees already declared done/failed.
	if t.as != nil {
		if verdicts, total, derr := t.as.SurfaceVerdictDigest(t.taskID, 15); derr == nil && total > 0 {
			out["surface_verdicts"] = map[string]any{
				"total": total,
				"items": verdicts,
				"note":  "Closed surfaces from set_surface_verdict: verified / not_confirmed / blocked / out_of_budget. A not_confirmed verdict on one specific attack mechanic (e.g. HTTP desync or SSTI) closes only that specific mechanic on that route — it does NOT block testing distinct vulnerability classes (e.g. IDOR/BOLA, auth-bypass, business-logic, mass-assignment) or newly discovered parameterized inputs in canonical_surface_backlog.",
			}
		}
	}
	// goals summary folded in so the planner needn't call list_goals each round.
	goals, _ := t.ts.ListByKind(db.KindGoal, 100)
	gsum := make([]map[string]any, 0, len(goals))
	for _, g := range goals {
		var p map[string]any
		_ = json.Unmarshal(g.Payload, &p)
		g := map[string]any{"id": g.ID, "state": g.State, "text": p["text"]}
		for _, k := range []string{"target", "success_criteria", "proof_required", "min_severity", "budget_max_intents", "coverage_min_pct", "goal_mode"} {
			if v, ok := p[k]; ok {
				g[k] = v
			}
		}
		gsum = append(gsum, g)
	}
	out["goals"] = gsum
	// Hypotheses + coverage ledger: durable leads and the risk-class gap list. The
	// counts are always present so the planner knows the ledger exists even while
	// empty (a gated-on-nonempty section was the cold-start bug: never created →
	// never shown → never created).
	openH, closedH := []map[string]any{}, []map[string]any{}
	if t.ts != nil && t.ts.DB() != nil && t.taskID > 0 {
		if hyps, herr := t.ts.DB().TaskHypotheses(context.Background(), t.taskID, 50); herr == nil {
			for i := range hyps {
				h := &hyps[i]
				m := map[string]any{"id": h.ID, "vuln_class": h.VulnClass, "summary": firstLine(h.ClaimSummary, 120), "state": h.State}
				if h.State == "refuted" || h.State == "blocked" {
					m["close_reason"] = firstLine(h.CloseReason, 120)
					closedH = append(closedH, m)
				} else {
					openH = append(openH, m)
				}
			}
		}
	}
	out["open_hypotheses"] = openH
	out["closed_hypotheses"] = closedH
	// Surface/threat ledgers: compact counts + the next untested surface keys /
	// needs_test threat keys so the planner can dispatch role-tagged intents
	// without re-reading the whole ledger.
	untestedSurface := []string{}
	for _, r := range t.surfaceRows(0) {
		if r.CoverageStatus == "untested" && len(untestedSurface) < 8 {
			untestedSurface = append(untestedSurface, r.Key)
		}
	}
	needsTestThreat := []string{}
	for _, r := range t.threatRows(0) {
		if r.Status == "needs_test" && len(needsTestThreat) < 8 {
			needsTestThreat = append(needsTestThreat, r.Key)
		}
	}
	out["surface_ledger"] = map[string]any{"counts": t.surfaceCounts(), "untested_keys": untestedSurface}
	out["threat_ledger"] = map[string]any{"counts": t.threatCounts(), "needs_test_keys": needsTestThreat}
	// Capability ledger: what the operator can already do, what an open goal still
	// needs, and what is out of reach. Without it a chain goal has no durable state.
	held, required, closedCaps := t.capabilityOverview()
	out["capabilities"] = map[string]any{"held": len(held), "required": len(required), "closed": len(closedCaps)}
	if len(held) > 0 {
		out["capabilities_held"] = held
	}
	if len(required) > 0 {
		out["capabilities_required"] = required
	}
	if len(closedCaps) > 0 {
		out["capabilities_closed"] = closedCaps
	}
	if block := t.coverageLedgerBlock(); block != "" {
		out["coverage_ledger"] = block
	}
	// Canonical class matrix: which risk classes are still pending / follow_up
	// across the task's coverage ledger (full matrix via coverage_matrix).
	if m := t.coverageMatrixForTask(); m != nil {
		out["coverage_matrix"] = map[string]any{
			"classes_total":               len(m.Classes),
			"covered":                     len(m.Covered),
			"pending":                     m.Pending,
			"follow_up":                   m.FollowUp,
			"unmapped_risk_areas":         m.Unmapped,
			"cells_total":                 m.CellsTotal,
			"cells_covered":               m.CellsCovered,
			"cells_follow_up":             m.CellsFollowUp,
			"cells_claimed":               m.CellsClaimed,
			"eligible_total":              m.EligibleTotal,
			"eligible_covered":            m.EligibleCovered,
			"eligible_pending":            m.EligiblePending,
			"discovery_complete":          m.DiscoveryComplete,
			"unknown_surface_pending":     m.UnknownSurfacePending,
			"canonical_routes_total":      m.CanonicalRoutesTotal,
			"canonical_routes_returned":   m.CanonicalRoutesReturned,
			"canonical_surface_truncated": m.CanonicalSurfaceTruncated,
			"surface_basis":               "discovered canonical routes/inputs + signal-matched classes; unknown routes/chains/state are outside this denominator",
			"not_global_assurance":        true,
		}
	}
	// Portfolio balance: where the open/running intents are pointed versus the
	// pending coverage classes; warns when the pool converges on one class.
	if bal := t.dispatchBalance(); bal != nil {
		out["dispatch_balance"] = bal
	}
	// hints: strategic hints the human/main agent attached to the graph through add_hint; folded in so the
	// planner reads them every round when generating intents (otherwise they are written but never read).
	hints, _ := t.ts.ListByKind(db.KindHint, 50)
	hsum := make([]map[string]any, 0, len(hints))
	for _, h := range hints {
		var p map[string]any
		_ = json.Unmarshal(h.Payload, &p)
		// Triage feedback hints are rendered once, in the structured
		// triage_feedback block below — do not repeat the same long text here.
		if fb, _ := p["triage_feedback"].(bool); fb {
			continue
		}
		hint := map[string]any{"id": h.ID, "state": h.State, "text": p["text"]}
		if findingTrafficBindingEnabled() && p["traffic_refs"] != nil {
			hint["traffic_refs"] = p["traffic_refs"]
		}
		hsum = append(hsum, hint)
	}
	out["hints"] = hsum
	if t.ts.DB() != nil {
		var hintsTotal int
		if herr := t.ts.DB().QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind=$2 AND state='active' AND (expires_at IS NULL OR expires_at > now())`, t.ts.ID(), db.KindHint).Scan(&hintsTotal); herr == nil {
			out["hints_total"] = hintsTotal
			if omitted := hintsTotal - len(hsum); omitted > 0 {
				out["hints_omitted"] = omitted
			}
		}
	}
	// Structured triage feedback (needs_evidence / quarantined): the triager's
	// missing-proof checklist and suggested next test, surfaced as a first-class
	// block so the planner reads it every round instead of mining hint prose.
	if fb := t.triageFeedbackEntries(hints); len(fb) > 0 {
		out["triage_feedback"] = fb
	}
	// lineage from the exploration edges: an intent's parents (what it
	// derived_from — possibly several facts combined) and its yields (the
	// facts/findings it produced). factFrom maps a fact → the intent that
	// produced it. This is the relationship layer the flat lists lacked.
	edges, _ := t.ts.Edges(5000)
	parentsOf := map[int64][]int64{}
	yieldsOf := map[int64][]int64{}
	factFrom := map[int64]int64{}
	derivedFrom := map[int64]bool{} // node used as the source of a derived node (e.g. a lead fact a intent was derived from)
	for _, e := range edges {
		switch e.Rel {
		case db.RelDerivedFrom, db.RelSpawns: // upstream: derived_from (fact/finding/intent→intent) or spawns (origin fact→goal, legacy begin→intent)
			parentsOf[e.To] = append(parentsOf[e.To], e.From)
			derivedFrom[e.From] = true
		case db.RelYields: // intent --yields--> fact/finding
			yieldsOf[e.From] = append(yieldsOf[e.From], e.To)
			factFrom[e.To] = e.From
		}
	}
	// cold-digest §6: members folded into an active digest are shown via cold_digests
	// (below), not the flat recent_* lists. `covered` maps member id → its digest id.
	// §6 render-time revival check: a covered member that has become hot again (a new
	// intent derived from it) must reappear this round — so `hidden` folds a member out
	// only when it is covered AND still cold.
	covered, _ := t.ts.CoveredMembers()
	// Render-time hot set (ancestor of a live intent / fact under a live intent).
	// §6 revival check: a covered member that revived (now hot) must NOT stay folded
	// — hidden() only folds a member out when it is covered AND still cold. Computed
	// every round (cheap for real graph sizes); nil map degrades safely.
	var hotAtRender map[int64]bool
	if cg, _, err := loadColdGraph(t.ts); err == nil {
		hotAtRender = cg.hotSet()
	}
	hidden := func(id int64) bool { _, c := covered[id]; return c && !hotAtRender[id] }
	const openIntentsCap = 30
	fr, _ := t.ts.Frontier(openIntentsCap) // priority DESC, id ASC - the top N by priority; the real total is in frontier_open
	out["open_intents"] = compactIntents(fr, parentsOf, yieldsOf)
	all := t.allIntentNodes()
	var running, recentDone []*db.Node
	for _, n := range all {
		switch n.State {
		case "running":
			running = append(running, n)
		case "done", "blocked", "exhausted":
			if hidden(n.ID) {
				continue // in a cold_digest and still cold — shown via cold_digests (§6.2)
			}
			recentDone = append(recentDone, n) // newest first (all is ordered by id descending); folded ones are skipped, and the newest N are taken on output
		}
	}
	out["running_intents"] = compactIntents(running, parentsOf, yieldsOf)
	// elapsed_min on each running intent is the planner's steering signal.
	// Without a clock the planner never steered or cut a worker (4 steer_work
	// calls in a 2h47m run; 20/40 intents ended run_time_exhausted).
	if ri, ok := out["running_intents"].([]map[string]any); ok && len(ri) > 0 {
		now := time.Now()
		byID := make(map[int64]*db.Node, len(running))
		for _, n := range running {
			byID[n.ID] = n
		}
		for _, m := range ri {
			id, _ := m["id"].(int64)
			if n := byID[id]; n != nil && !n.CreatedAt.IsZero() {
				// elapsed_min is the worker's RUN time since it was claimed, not the
				// queue wait: with every worker slot busy an intent can sit open for
				// an hour before it starts (a worker created 09:17, claimed 10:25, was
				// killed at 10:31 as ">45m" after only 6 minutes of work). queued_min
				// carries the wait separately.
				start := n.CreatedAt
				if n.ClaimedAt != nil && !n.ClaimedAt.IsZero() {
					start = *n.ClaimedAt
					if q := int(n.ClaimedAt.Sub(n.CreatedAt).Minutes()); q > 0 {
						m["queued_min"] = q
					}
				}
				elapsed := int(now.Sub(start).Minutes())
				if elapsed < 0 {
					elapsed = 0
				}
				m["elapsed_min"] = elapsed
				// A worker run is tier-capped at ~4–35 minutes (measured 4–36 min
				// completed−claimed). An intent still running well past that is stuck
				// or being retried: steer it to bank and close, or read its trace.
				if elapsed >= 40 {
					m["overdue"] = true
				}
			}
		}
	}
	// Paused and stopped intents used to be invisible to the planner: it could
	// not tell them from never-tried directions and would reissue duplicates or
	// be forced into the hard floor while paused work existed. Surface bounded
	// windows with their typed blocked_reason (see compactIntents).
	const attentionIntentsCap = 10
	var paused, stopped []*db.Node
	for _, n := range all {
		switch n.State {
		case "paused":
			paused = append(paused, n)
		case "stopped":
			stopped = append(stopped, n)
		}
	}
	if len(paused) > attentionIntentsCap {
		paused = paused[:attentionIntentsCap]
	}
	if len(stopped) > attentionIntentsCap {
		stopped = stopped[:attentionIntentsCap]
	}
	if len(paused) > 0 {
		out["paused_intents"] = compactIntents(paused, parentsOf, yieldsOf)
	}
	if len(stopped) > 0 {
		out["stopped_intents"] = compactIntents(stopped, parentsOf, yieldsOf)
	}
	// escalation + handover digests (P2/P4): deterministic age-bucketed views
	// over the same intent list, capped by construction (see
	// handover_digest.go). The escalation section also carries per-host
	// running counts when the asset store can resolve running anchors to
	// hosts in one batched lookup; without an asset store the line is absent.
	now := time.Now()
	escLines := escalationDigest(all, now)
	if line := t.runningByHostLine(running); line != "" {
		escLines = append(escLines, "  "+line)
	}
	out["escalation"] = strings.Join(escLines, "\n")
	out["handover"] = strings.Join(handoverDigest(all, t.huntPriorLines(), now), "\n")
	// class_coverage: a per-task histogram of dispatched intents by vulnerability class
	// plus the known classes never attempted, so the planner can see its own monoculture
	// ("74 auth-bypass / 0 file-upload") and is pushed to diversify the portfolio instead
	// of reaching for the same classes every round.
	scoutIntentsDispatched := 0
	var cachedPortfolio *db.WildcardHostPortfolio
	{
		// One shared computation with coverage_worklist: class histogram plus
		// per-host dispatch credit read from summary, detail AND asset ids.
		var classCounts map[string]int
		var dispatchedByHost map[string]map[string]int
		if t.ts != nil && t.ts.DB() != nil {
			classCounts, dispatchedByHost = dispatchedClassesForWorklistDB(context.Background(), t.ts.DB(), all)
		} else {
			classCounts, dispatchedByHost = dispatchedClassesForWorklist(all)
		}
		for _, n := range all {
			var ip map[string]any
			if json.Unmarshal(n.Payload, &ip) != nil {
				continue
			}
			if tier, _ := ip["tier"].(string); strings.EqualFold(strings.TrimSpace(tier), "scout") {
				scoutIntentsDispatched++
			}
		}
		if len(classCounts) > 0 {
			unattempted := make([]string, 0, 8)
			for _, cls := range db.KnownIntentClasses() {
				if classCounts[cls] == 0 {
					unattempted = append(unattempted, cls)
				}
			}
			classCov := map[string]any{
				"dispatched_by_class": classCounts,
				"never_attempted":     unattempted,
				"note":                "Dispatched intents per vulnerability class this task. A diverse portfolio finds more bugs: when dispatching new intents, prefer classes in recommended_untested_classes or never_attempted whose priors fit the target over re-dispatching the same class.",
			}
			if t.ts != nil && t.ts.DB() != nil && t.taskID > 0 {
				if routes, inputs, _, rerr := t.ts.DB().ListTaskCanonicalSurface(context.Background(), t.taskID, 150); rerr == nil && len(routes) > 0 {
					var byHost map[string]map[string]int
					if len(dispatchedByHost) > 0 {
						byHost = dispatchedByHost
					}
					if recs := RecommendUntestedClassesForSurfaceDispatched(routes, inputs, classCounts, byHost); len(recs) > 0 {
						classCov["recommended_untested_classes"] = recs
					}
					// Deterministic, payout-weighted coverage backlog: the same signal-driven
					// recommendations plus untested object-ID inputs, ready for dispatch
					// (bug-bounty ranking #2). The planner is told to dispatch its top items;
					// it is code-generated so coverage never depends on model recall.
					if work := BuildCoverageWorklist(routes, inputs, classCounts, byHost, 10); len(work) > 0 {
						classCov["bug_bounty_worklist"] = work
					}
				}
			}
			out["class_coverage"] = classCov
		}
	}
	// threat_model + assumption ledger: the planner's model of the target (actors,
	// assets, trust boundaries, flows, trigger conditions) and its explicit
	// beliefs. Carried every round so a value-gated direction stays open as
	// needs_source instead of being killed on a failed guess. Counts are always
	// present so the planner knows the ledgers exist even while empty.
	{
		tmCounts := t.threatModelCounts()
		tmOut := map[string]any{"counts": tmCounts, "model_gaps": t.modelGaps(),
			"note": "Target model rows (actor|asset|boundary|flow|trigger) keyed by key. Cite the key in add_intent model_ref; update with record_threat_model; model_gaps = rows no intent has exercised yet."}
		if rows := t.threatModelRows(14); len(rows) > 0 {
			compact := make([]map[string]any, 0, len(rows))
			for _, r := range rows {
				compact = append(compact, map[string]any{"key": r.Key, "section": r.Section, "status": r.Status, "statement": clipCoverageRunes(r.Statement, 160)})
			}
			tmOut["entries"] = compact
		}
		out["threat_model"] = tmOut
		asCounts := t.assumptionCounts()
		asOut := map[string]any{"counts": asCounts,
			"note": "Explicit beliefs about the target. killed/refuted only when the mechanism is disproven; a value you cannot derive yet is needs_source with provenance + reopen_on. Update with record_assumption."}
		if rows := t.assumptionRows(10); len(rows) > 0 {
			compact := make([]map[string]any, 0, len(rows))
			for _, r := range rows {
				compact = append(compact, map[string]any{"claim": r.Claim, "status": r.Status, "provenance": clipCoverageRunes(r.Provenance, 80), "falsifier": clipCoverageRunes(r.Falsifier, 110)})
			}
			asOut["entries"] = compact
		}
		if rc := t.assumptionReopenCandidates(5); len(rc) > 0 {
			asOut["reopen_candidates"] = rc
		}
		out["assumption_ledger"] = asOut
	}
	// intent_stats: activity-derived effort per intent (tool calls, Bash vs
	// workbench HTTP, errors, tokens) so the planner can see enumeration-heavy
	// intents instead of guessing where the round went.
	if stats := t.intentActivityStats(); stats != nil {
		out["intent_stats"] = stats
	}
	// http_traffic: run-level status counts (404 share, auth denials) and
	// state_drift (GET 200 response bodies that changed during the run) from the
	// traffic store, when the server lane wired the seam.
	if tr := t.trafficStats(); tr != nil {
		out["http_traffic"] = tr
	}
	// target_state: which generation of the target's state this run is attacking. A lab
	// instance (or a staging deploy) can reset under the run; everything learned about
	// state before that reset is stale, so the planner sees the epoch and the reset
	// moment every round instead of discovering it (or not) by accident.
	if epochID, epochSummary, epochNo := latestTargetEpoch(t.ts); epochID > 0 {
		out["target_state"] = map[string]any{
			"epoch":      epochNo,
			"reset_fact": epochID,
			"summary":    epochSummary,
			"note":       "The target reset during this run. Facts, accounts and surface verdicts recorded BEFORE reset_fact describe state that no longer exists: re-register/re-verify before concluding anything, and never use pre-reset evidence to prove a goal exhausted.",
		}
	}
	// capability_gates: authorization boundaries the TARGET named in its own 401/403
	// bodies (registrar_only, org_admin_required, plan_required...). These are pivots,
	// not dead ends: the gate names the capability and often the principal.
	if t.ts != nil && t.ts.DB() != nil && t.taskID > 0 {
		if gates, gerr := t.ts.DB().ListCapabilityGates(context.Background(), t.taskID, 40); gerr == nil && len(gates) > 0 {
			items := make([]map[string]any, 0, len(gates))
			for _, g := range gates {
				items = append(items, map[string]any{
					"method": g.Method, "url_template": g.URLTemplate, "gate_code": g.GateCode,
					"principal": g.Principal, "seen_count": g.SeenCount,
				})
			}
			out["capability_gates"] = map[string]any{
				"total": len(gates), "items": items,
				"note": "Authorization boundaries the target named itself. Do NOT fuzz the consumer gate; dispatch producers (role/plan/membership grant routes, approval ceremonies, admin workflows) or authenticate as the named principal (credential testing, recovery flows, default credentials within RoE).",
			}
		}
		// seeded_principals: pre-existing accounts proven by existence oracles, with this
		// run's own registrations already filtered out at record time.
		if ps, perr := t.ts.DB().ListSeededPrincipals(context.Background(), t.taskID, 40); perr == nil && len(ps) > 0 {
			items := make([]string, 0, len(ps))
			for _, p := range ps {
				items = append(items, p.Identifier)
			}
			out["seeded_principals"] = map[string]any{
				"total": len(ps), "items": items,
				"note": "Accounts that existed on the target BEFORE this run (existence-oracle proven; this run's own registrations excluded). First-class credential-testing candidates: default/weak credentials, recovery-flow behavior, password spraying within RoE limits.",
			}
		}
		// wide_scope_portfolio & wildcard_host_triage: unify canonical_routes, unprobed
		// scope/domain/service assets, host-level surface_spend, and confirmed findings
		// so wide-scope hunts funnel cheap scouts onto unprobed non-prod/acquired-brand
		// apps, commit deeply to top 3-5 custom apps, and avoid brochureware/saturation traps.
		if p, perr := t.ts.DB().ListWildcardHostPortfolio(context.Background(), t.taskID); perr == nil && p != nil {
			cachedPortfolio = p
			if p.IsWideScope {
				out["wide_scope_portfolio"] = map[string]any{
					"total_hosts_in_scope":      p.TotalHostsInScope,
					"distinct_clusters":         p.DistinctClusters,
					"probed_hosts":              p.ProbedHosts,
					"unprobed_hosts":            p.UnprobedHosts,
					"distinct_root_domains":     p.DistinctRootDomains,
					"primary_root_domain":       p.PrimaryRootDomain,
					"total_host_intents_spent":  p.TotalHostIntentsSpent,
					"top_host_by_spend":         p.TopHostBySpend,
					"top_host_spend_share_pct":  p.TopHostSpendSharePct,
					"trap_intents_spent":        p.TrapIntentsSpent,
					"scout_intents_dispatched":  scoutIntentsDispatched,
					"commit_targets":            p.CommitTargets,
					"unprobed_scout_candidates": p.UnprobedScoutCandidates,
					"saturated_hosts":           p.SaturatedHosts,
					"low_ev_traps":              p.LowEVTraps,
					"collapsed_clusters":        p.CollapsedClusters,
					"note":                      "Wide-scope portfolio funnel. Wave 1: use wide_scope_triage or tier=\"scout\" (4m) on unprobed_scout_candidates (never monolithic *.domain intents). Wave 2: lock standard/chain_lead depth onto top 3-5 commit_targets (real auth/mutating APIs, non-prod, secondary roots). Wave 3: park saturated_hosts and ignore low_ev_traps (brochureware/careers/telemetry).",
				}
			}
			if len(p.RankedAll) >= 3 {
				top := p.RankedAll
				if len(top) > 15 {
					top = top[:15]
				}
				out["wildcard_host_triage"] = map[string]any{
					"total_ranked": len(top),
					"top_hosts":    top,
					"note":         "Top-EV host clusters ranked by real auth/mutating/API routes, untested inputs, non-prod/secondary-root novelty, minus brochureware and saturation penalties.",
				}
			}
		}
		// auth_matrix_summary: traffic-observed principals, reusable object IDs, and
		// untested cross-principal authorization cells (automatically populated from
		// captured traffic so BOLA/BFLA chaining works across workers).
		if ams, aerr := t.ts.DB().AuthMatrixSummaryForTask(context.Background(), t.taskID); aerr == nil &&
			(ams.PrincipalsCount > 0 || ams.ObservedObjectsCount > 0 || ams.TotalCells > 0) {
			out["auth_matrix_summary"] = map[string]any{
				"principals_count":       ams.PrincipalsCount,
				"observed_objects_count": ams.ObservedObjectsCount,
				"total_cells":            ams.TotalCells,
				"untested_cells":         ams.UntestedCells,
				"anomaly_cells":          ams.AnomalyCells,
				"principals":             ams.Principals,
				"top_observed_objects":   ams.TopObservedObjects,
				"note":                   "Traffic-discovered authenticated principals, object IDs, and planned BOLA/BFLA matrix cells. Use these object IDs and cross-principal pairs directly instead of re-discovering them.",
			}
			// The "mandatory scripted sweep" backlog: actual untested cells, not just counts.
			// Top 8 are enough for the planner to dispatch an authorization sweep intent;
			// authz_sweep_plan returns more with the procedure text.
			if cells, cerr := t.ts.DB().ListUntestedAuthMatrixCells(context.Background(), t.taskID, 8); cerr == nil && len(cells) > 0 {
				if ams2, ok := out["auth_matrix_summary"].(map[string]any); ok {
					ams2["untested_cells_top"] = cells
					ams2["note"] = ams2["note"].(string) + " When untested_cells > 0, dispatch an authorization sweep intent using authz_sweep_plan: two accounts in different tenants plus anonymous, every object-id route x method, scripted over every cell."
				}
			}
		}
	}
	// our_identities: the accounts/centres this run minted itself. Signup endpoints are
	// existence oracles; after we register an address, a later email_taken on it proves
	// nothing about seeded tenants (a historical run filed a false 'seeded account
	// takeover' finding exactly this way).
	if t.ts != nil && t.ts.DB() != nil && t.taskID > 0 {
		rows, err := t.ts.DB().QueryContext(context.Background(),
			`SELECT kind, identifier FROM target_identities WHERE task_id=$1 ORDER BY id DESC LIMIT 200`, t.taskID)
		if err == nil {
			byKind := map[string]int{}
			sample := make([]string, 0, 20)
			total := 0
			for rows.Next() {
				var kind, ident string
				if rows.Scan(&kind, &ident) != nil {
					continue
				}
				total++
				byKind[kind]++
				if len(sample) < 20 {
					sample = append(sample, kind+":"+ident)
				}
			}
			rows.Close()
			if total > 0 {
				out["our_identities"] = map[string]any{
					"total":   total,
					"by_kind": byKind,
					"sample":  sample,
					"note":    "Identities THIS RUN created (accounts, centres, tenants). An existence-oracle hit (409 email_taken / 'already registered') on one of these is our own registration, never evidence of a seeded tenant; seeded fixtures must be identified some other way.",
				}
			}
		}
	}
	// done_intents_total: the total number of finished intents (done/blocked/exhausted), named alongside
	// recent_done_intents - the latter is only a truncated newest window of it. Side by side the two keys are self-describing: "you see N/total",
	// so the planner does not mistake "not shown" for "never dispatched" when deduplicating, with no extra explanation in the prompt.
	if dt, err := t.ts.CountFinishedIntents(); err == nil {
		out["done_intents_total"] = dt
	}
	// frontier_open: the real total of open intents (open_intents is only the truncated view of the top N by priority).
	frontierOpen := len(fr)
	if fo, err := t.ts.CountOpenIntents(); err == nil {
		frontierOpen = fo
	}
	out["frontier_open"] = frontierOpen
	// saturation: nothing queued and nothing uncovered — no intent is open and
	// every canonical coverage class is covered/not_applicable/follow_up-resolved.
	// The next round must dispatch ONE bounded intent on the best remaining lead
	// (open triage_feedback, graph_overview.leads, an open hypothesis, an
	// escalation candidate, a gate named by a fact) or close the goal — not
	// re-read the same ledger. A stalled frontier spent 50 minutes in this state
	// (two "Planner stall detected" notes) before dispatching again.
	if frontierOpen == 0 {
		if m := t.coverageMatrixForTask(); m != nil && len(m.Pending) == 0 && len(m.FollowUp) == 0 && m.CellsClaimed == 0 && m.EligiblePending == 0 && !m.UnknownSurfacePending && !m.CanonicalSurfaceTruncated {
			// The class matrix is not the denominator. A canonical route/input
			// worklist can still have untested cells after every class has a
			// terminal entry; fail closed if the worklist cannot be read.
			pendingWorklist := 1
			if items, _, _, _, werr := t.coverageWorklistItems(context.Background(), 1); werr == nil {
				pendingWorklist = len(items)
			}
			if pendingWorklist == 0 {
				out["saturation"] = map[string]any{
					"frontier_open":        0,
					"pending_classes":      0,
					"follow_up":            m.FollowUp,
					"unknown_surface_risk": true,
					"surface_basis":        "discovered routes/inputs only — saturation is not global assurance",
					"next":                 "No queued/uncovered work on the discovered map. Dispatch depth/escalation on the best lead, or extend discovery with browser_session/js_pipeline/map_surface and app_research_state prior routes. Only an open-ended hunt with genuinely no unexplored direction may close exhausted=true; a finite goal never closes by exhaustion. Do not re-read the same ledger round after round.",
				}
			}
		}
	}
	// findings (confirmed vulns) and facts (worker exploration results) are
	// now distinct node kinds. recent_facts surfaces fact summaries (esp.
	// negative results) so the planner sees them in one call; full content
	// via node_detail(id).
	vulnNodes, _ := t.ts.ListByKind(db.KindFinding, 1000)
	factNodesAll, _ := t.ts.ListByKind(db.KindFact, 1000) // newest first
	// Current memory only: superseded/retracted facts remain in history via
	// list_facts(include_superseded=true) / node_detail but are not repeated as current.
	factNodes := make([]*db.Node, 0, len(factNodesAll))
	for _, n := range factNodesAll {
		if n != nil && db.FactPayloadCurrent(n.Payload) {
			factNodes = append(factNodes, n)
		}
	}
	// Totals must come from SQL, not len(capped newest-1000 window): a large
	// graph otherwise reports a capped count as the total (and finding nodes
	// include quarantined/needs_evidence/duplicate rows, so confirmed is
	// reported separately from the triage health below).
	findingsTotal := len(vulnNodes)
	if n, cerr := t.ts.CountByKind(db.KindFinding); cerr == nil {
		findingsTotal = n
	}
	out["findings_total"] = findingsTotal
	if candidates, err := t.ts.EscalationCandidates(50); err == nil && len(candidates) > 0 {
		out["escalation_candidates"] = candidates
	}
	factsTotal := len(factNodes)
	if n, cerr := t.ts.CountByKind(db.KindFact); cerr == nil {
		// Preserve the old SQL-total semantics for legacy callers except for
		// superseded/retracted rows hidden above (best-effort).
		if len(factNodes) < 1000 {
			factsTotal = len(factNodes)
		} else {
			factsTotal = n
		}
	}
	out["facts"] = factsTotal // current exploration facts/conclusions (including negative conclusions)
	if t.ts != nil && t.ts.DB() != nil && t.taskID > 0 {
		if usage, berr := t.ts.DB().BudgetUsageForTask(context.Background(), t.taskID); berr == nil && (usage.Configured || usage.Exhausted) {
			out["budget"] = map[string]any{
				"configured": usage.Configured, "max_intents": usage.MaxIntents, "used_intents": usage.UsedIntents,
				"max_cost_usd": usage.MaxCostUSD, "used_cost_usd": usage.UsedCostUSD,
				"max_tool_calls": usage.MaxToolCalls, "used_tool_calls": usage.UsedToolCalls,
				"max_wall_seconds": usage.MaxWallSeconds, "used_wall_seconds": usage.UsedWallSeconds,
				"exhausted": usage.Exhausted, "exhausted_kinds": usage.ExhaustedKinds,
			}
		}
		if exps, _, eerr := t.ts.DB().ListExperimentIntents(context.Background(), t.taskID, 10, 0); eerr == nil && len(exps) > 0 {
			rows := make([]map[string]any, 0, len(exps))
			for _, e := range exps {
				row := map[string]any{
					"intent_id": e.IntentID, "state": e.State, "expected_value": e.ExpectedValue,
					"voi_score": e.VOIScore, "total_score": e.TotalScore, "legacy_unstructured": e.LegacyUnstructured,
				}
				if e.Experiment != nil {
					row["expected_outcome"] = e.Experiment.ExpectedOutcome
					row["falsifiers"] = e.Experiment.Falsifiers
					row["distinguishing_power"] = db.DistinguishingPower(len(e.Experiment.CompetingHypothesisIDs))
				}
				if e.Outcome != nil {
					row["calibration_signal"] = e.Outcome.CalibrationSignal
				}
				rows = append(rows, row)
			}
			out["experiment_intents"] = rows
		}
	}
	// findings are the task's highest-value product → the overview carries the newest window (≤10 entries; vulnNodes is already ordered by id descending, i.e. newest first),
	// so the planner sees the most recently confirmed vulnerabilities at a glance every round when judging goals; use list_findings for everything/older.
	// Each entry keeps only {id, summary, from_intent?}: from_intent is the intent that produced this vulnerability.
	// evidence/assets/vulnclass/severity/state etc. remain available through list_findings / node_detail(id).
	const findingListCap = 10
	findingList := make([]map[string]any, 0, findingListCap)
	for _, n := range vulnNodes {
		if len(findingList) >= findingListCap {
			break
		}
		triageStatus := ""
		if st, found, serr := t.ts.FindingStatusForNode(n.ID); serr == nil && found {
			triageStatus = st
			if st == db.FindingQuarantined || st == db.FindingFalsePositive || st == db.FindingIgnored {
				continue
			}
		}
		var fp map[string]any
		_ = json.Unmarshal(n.Payload, &fp)
		m := map[string]any{"id": n.ID, "summary": fp["summary"]}
		if sev, ok := fp["severity"].(string); ok && sev != "" {
			m["severity"] = sev
		}
		if vc, ok := fp["vulnclass"].(string); ok && vc != "" {
			m["vulnclass"] = vc
		}
		if triageStatus != "" {
			m["triage_status"] = triageStatus
		}
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from // which intent produced this vulnerability
		}
		findingList = append(findingList, m)
	}
	out["finding_list"] = findingList
	if omitted := len(vulnNodes) - len(findingList); omitted > 0 {
		out["finding_list_omitted"] = omitted
	}
	// finding_health / activity_health: triage-pile and worker-failure digests
	// for planner overview/review context. finding_list above is a newest-10 window that
	// skips quarantined rows; these blocks aggregate the whole pile (status
	// counts, oldest unresolved age, stuck high/critical findings) and the
	// exploration's stall-block / tool-error totals. Errors degrade silently:
	// the blocks are simply absent, matching other overview sections.
	confirmedFindings := 0
	primitiveFindings := 0
	if fh, herr := t.ts.FindingHealthDigest(); herr == nil && len(fh.Counts) > 0 {
		out["finding_health"] = fh
		// Deliverable findings only: the number goal acceptance checks care about.
		confirmedFindings = fh.Counts["confirmed"]
		primitiveFindings = fh.Counts[db.FindingPrimitive]
		out["confirmed_findings_total"] = confirmedFindings
	}
	depthMode := map[string]any{
		"active":             confirmedFindings+primitiveFindings > 0,
		"confirmed_findings": confirmedFindings,
		"primitives":         primitiveFindings,
	}
	if confirmedFindings+primitiveFindings > 0 {
		depthMode["required_tier"] = "chain_lead"
		depthMode["budget_minutes"] = "60-90"
		depthMode["max_escalation_attempts"] = 3
		depthMode["policy"] = "post-finding depth: escalate confirmed findings/primitives into higher impact; chain checkpoints required; do not default back to breadth sweeps"
	}
	out["depth_mode"] = depthMode
	if bm := browserModeData(t); bm != nil {
		out["browser_mode"] = bm
	}
	if am := t.appResearchStateBlock(); am != nil {
		out["app_research_state"] = am
	}
	if stallBlocks, topTools, stallByWorker, derr := t.ts.ActivityDigest(); derr == nil && (stallBlocks > 0 || len(topTools) > 0) {
		out["activity_health"] = map[string]any{
			"stall_blocks":    stallBlocks,
			"stall_by_worker": stallByWorker,
			"top_tool_errors": topTools,
		}
	}
	// recent_facts: the newest window of non-folded facts (≤N; factNodes is ordered by id descending, i.e. newest first). Ones already folded into a
	// digest and still cold (hidden) go to cold_digests and are not repeated here. Each is {id, summary, from_intent?,
	// confidence?}; use node_detail(id) for details such as evidence. Page further back with list_facts.
	factEntries := make([]map[string]any, 0, len(factNodes))
	for _, n := range factNodes {
		if hidden(n.ID) {
			continue // already folded into a digest and still cold - see cold_digests
		}
		m := compactNode(n)
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from // which intent produced this fact
		}
		// Carry confidence into the overview: let the planner see at a glance which conclusion is only inferred (especially negative ones -
		// do not treat those as ironclad); evidence is long, so it is left to node_detail(id).
		var fp map[string]any
		if json.Unmarshal(n.Payload, &fp) == nil {
			if c, ok := fp["confidence"].(string); ok && c != "" {
				m["confidence"] = c
			}
		}
		factEntries = append(factEntries, m)
	}
	recentFacts := selectRecentFactEntries(factEntries)
	out["recent_facts"] = recentFacts
	out["recent_facts_total"] = len(factNodes)
	if omitted := len(factNodes) - len(recentFacts); omitted > 0 {
		out["recent_facts_omitted"] = omitted
	}
	// leads: recorded handoff leads ("Handoff lead: ...", "Leads for the Planner:
	// ...", "Lead: ...") that no intent has been derived from yet. They are the
	// workers' own next-test / anomaly notes — work or explicitly dismiss them
	// before starting another class sweep. A lead leaves this block once an
	// intent is derived from its fact (parent_ids=[fact_id]).
	if leads := leadFacts(factNodes, derivedFrom); len(leads) > 0 {
		out["leads"] = leads
	}
	// recent_done_intents: the newest window of non-folded finished intents (≤N; recentDone is already ordered by id descending).
	// For older ones see the done_intents_total count + node_detail(id).
	const recentDoneCap = 12
	if len(recentDone) > recentDoneCap {
		recentDone = recentDone[:recentDoneCap]
	}
	out["recent_done_intents"] = compactIntents(recentDone, parentsOf, yieldsOf)
	// cold-digest §6.1: digest bodies of the folded cold region, taken newest-member-first up to N; digests cut off by that are
	// given as bare ids only (still expandable with expand_digest), so the cold region's only exit cannot grow without bound.
	const coldDigestsCap = 15
	if cds, more := coldDigestsRecent(t.ts, coldDigestsCap); len(cds) > 0 {
		out["cold_digests"] = cds // [{id, body, member_count}] - read body directly (§6.1)
		if len(more) > 0 {
			out["cold_digests_more"] = more // ids of the older digests that were cut off; expand them with expand_digest(id)
		}
	}
	// the original task (root) so the planner always has it, not just the
	// decomposed goals.
	if description, goal, err := t.ts.Root(); err == nil {
		out["task"] = map[string]any{"description": description, "goal": goal}
	}
	// Direct source tasks are a live, read-only blackboard view. Keep their
	// summaries in a separate field so their intents never enter this task's
	// frontier or get mistaken for locally claimable work.
	out["related_tasks"] = t.relatedTaskOverviews()
	// coverage: a rough asset test coverage reference - of the assets inside the scope (task_scope), the share
	// touched by a fact + by_type (per type: total/tested). To see which specific assets are untested, the agent calls list_untested_assets on demand and judges for itself. Task context only.
	// When the asset coverage feature is off (coverageDisabled): keep only host_count (situational awareness of the target host count) and
	// drop the coverage metrics denominator/tested/pct/by_type/note, to avoid polluting the context and to avoid pointing at the
	// already-hidden add_task_scope/list_untested_assets.
	if t.as != nil && t.ts != nil && t.taskID > 0 {
		{
			m := map[string]any{}
			if !t.coverageDisabled {
				if cov, err := t.as.TaskCoverageWithSources(t.taskID); err == nil {
					m["denominator"] = cov.Denominator
					m["tested"] = cov.Tested
					m["by_type"] = cov.ByType
					m["note"] = "coverage: asset test coverage (including endpoints and other related assets) across the scope of the current task and its directly linked tasks; call list_untested_assets or canonical_surface_matrix to inspect untested endpoints and parameterized inputs and dispatch parallel intents across distinct routes and vulnerability classes;"
					if cov.Denominator == 0 {
						m["pct"] = nil
						m["status"] = "scope not anchored"
					} else {
						m["pct"] = cov.Pct
					}
				}
				if t.ts.DB() != nil {
					if routes, inputs, hyps, cerr := t.ts.DB().ListTaskCanonicalSurface(context.Background(), t.taskID, 50); cerr == nil {
						if backlog := buildCanonicalSurfaceBacklog(routes, inputs, hyps); backlog != nil {
							out["canonical_surface_backlog"] = backlog
						}
					}
				}
				// scope: the task's own scope rows (its boundary and the filter
				// basis for asset queries), with company rows expanded into the
				// company's actual domain/ip/cidr/icp/keyword rules so the
				// planner sees the real boundary without calling list tools.
				if scopeRows, err := t.as.ListTaskScope(t.taskID); err == nil && len(scopeRows) > 0 {
					if len(scopeRows) > taskScopeMaxOverviewRows {
						scopeRows = scopeRows[:taskScopeMaxOverviewRows]
					}
					rows := make([]map[string]any, 0, len(scopeRows))
					for _, row := range scopeRows {
						entry := map[string]any{"kind": row.Kind, "source": row.Source}
						switch {
						case row.Domain != "":
							entry["value"] = row.Domain
						case row.Net != "":
							entry["value"] = row.Net
						case row.Value != "":
							entry["value"] = row.Value
						}
						if row.CompanyID != nil {
							entry["company_id"] = *row.CompanyID
							if row.CompanyName != "" {
								entry["company_name"] = row.CompanyName
							}
							if t.cs != nil {
								if rules, rerr := t.cs.GetScope(*row.CompanyID); rerr == nil && len(rules) > 0 {
									if len(rules) > taskScopeMaxCompanyRules {
										rules = rules[:taskScopeMaxCompanyRules]
									}
									expanded := make([]map[string]any, 0, len(rules))
									keywords := make([]string, 0, 4)
									for _, r := range rules {
										// Raw preserves the operator's verbatim input
										// (an IP stays a bare IP, ICP/keyword keep
										// their case); the normalized fields are
										// fallbacks for legacy rows without raw.
										v := r.Raw
										if v == "" {
											v = r.Domain
										}
										if v == "" {
											v = r.Net
										}
										if v == "" {
											v = r.Value
										}
										expanded = append(expanded, map[string]any{"kind": r.Kind, "value": v})
										if r.Kind == "keyword" {
											kw := r.Raw
											if kw == "" {
												kw = r.Value
											}
											if kw != "" {
												keywords = append(keywords, kw)
											}
										}
									}
									entry["company_scope"] = expanded
									if len(keywords) > 0 {
										entry["company_keywords"] = keywords
									}
								}
							}
						}
						rows = append(rows, entry)
					}
					m["scope"] = rows
				}
			}
			if hosts, err := t.as.HostsByTaskWithSources(t.taskID); err == nil {
				// Give only the host total, no longer flattening the host list into graph_overview (in large-scope tasks that is a huge amount of repeated
				// string carried every round, with limited value for planning decisions); look up specific hosts with list_assets on demand.
				m["host_count"] = len(hosts)
			}
			if len(m) > 0 {
				out["coverage"] = m
			}
		}
	}
	// chain_opportunities: deterministic Primitive x Consumer synthesizer pairing held
	// capabilities, Low/Medium findings, JS mining hints, and capability gates against
	// observed canonical routes to surface top-EV multi-hop High/Critical chains.
	if t.ts != nil {
		var synthRoutes []db.CanonicalRoute
		var synthInputs []db.CanonicalInput
		var synthGates []db.CapabilityGateRow
		if t.ts.DB() != nil && t.taskID > 0 {
			synthRoutes, synthInputs, _, _ = t.ts.DB().ListTaskCanonicalSurface(context.Background(), t.taskID, 120)
			synthGates, _ = t.ts.DB().ListCapabilityGates(context.Background(), t.taskID, 40)
		}
		heldCaps, reqCaps, _ := t.capabilityOverview()
		hintNodes, _ := t.ts.ListByKind(db.KindHint, 60)
		if opps := SynthesizeChainOpportunities(ChainSynthesisInput{
			HeldCapabilities:     heldCaps,
			RequiredCapabilities: reqCaps,
			Findings:             vulnNodes,
			Facts:                factNodes,
			Hints:                hintNodes,
			CapabilityGates:      synthGates,
			Routes:               synthRoutes,
		}, 8); len(opps) > 0 {
			out["chain_opportunities"] = map[string]any{
				"total": len(opps),
				"items": opps,
				"note":  "Top-EV 2-step chain opportunities synthesized from held capabilities, non-critical findings, JS hints, capability gates, and observed routes. Dispatch targeted chaining intents for the highest ev_score pairs.",
			}
		}
		var portfolioHosts []PortfolioHostInfo
		if cachedPortfolio != nil {
			for _, h := range cachedPortfolio.RankedAll {
				portfolioHosts = append(portfolioHosts, PortfolioHostInfo{
					Authority:    h.Authority,
					Technologies: h.Technologies,
					Status:       h.Status,
				})
			}
		}
		if transfers := SynthesizeTransferOpportunitiesWithPortfolio(heldCaps, vulnNodes, synthRoutes, portfolioHosts, 8); len(transfers) > 0 {
			out["transfer_opportunities"] = map[string]any{
				"total": len(transfers),
				"items": transfers,
				"note":  "Confirmed primitives/footholds ready for cross-root env-pair transfer, shared-stack transfer, sibling-host variant transfer, or 4-minute authenticated foothold delta-scout re-enumeration.",
			}
		}
		if unresumed := collectUnresumedChainCheckpoints(factNodes, all, 10); len(unresumed) > 0 {
			out["unresumed_chain_checkpoints"] = map[string]any{
				"total": len(unresumed),
				"items": unresumed,
				"note":  "Active Rung 1–3 chain checkpoints not yet resumed by any continuation intent. Dispatch add_intent with continuation_checkpoint_id=<checkpoint_node_id> (auto-promotes to chain_lead with _handoff/ artifact hydration).",
			}
		}
		statusByNode := map[int64]string{}
		if t.ts.DB() != nil && t.taskID > 0 {
			statusByNode, _ = t.ts.DB().FindingStatusByNode(t.taskID)
		}
		if leads := SynthesizeTypedChains(TypedChainInput{
			Facts:         factNodes,
			Findings:      vulnNodes,
			FindingStatus: statusByNode,
			OpenIntents:   all,
			History:       ChainHistory{Intents: all, YieldsOf: yieldsOf},
			Routes:        synthRoutes,
			Inputs:        synthInputs,
			Room:          8,
		}); len(leads) > 0 {
			out["unlocked_chains"] = leads
		}
	}
	return out
}

// runningByHostLine counts running intents per host from their payload
// asset anchors, resolving hosts with one batched GetByIDs lookup (no
// per-host store query exists). An intent anchored to several assets on the
// same host counts once for that host. Returns "" when no asset store is
// wired or no anchor resolves to a host; callers omit the line then.
func (t *ToolSet) runningByHostLine(running []*db.Node) string {
	if t.as == nil || len(running) == 0 {
		return ""
	}
	anchorsByIntent := make(map[int64][]int64, len(running))
	seen := map[int64]bool{}
	var allIDs []int64
	for _, n := range running {
		ids := payloadAssetIDs(n)
		if len(ids) == 0 {
			continue
		}
		anchorsByIntent[n.ID] = ids
		for _, id := range ids {
			if !seen[id] {
				seen[id] = true
				allIDs = append(allIDs, id)
			}
		}
	}
	if len(allIDs) == 0 {
		return ""
	}
	assets, err := t.as.GetByIDs(allIDs)
	if err != nil {
		return ""
	}
	hostOf := make(map[int64]string, len(assets))
	for _, a := range assets {
		if h := a.ScopeHost(); h != "" {
			hostOf[a.ID] = h
		}
	}
	counts := map[string]int{}
	for _, ids := range anchorsByIntent {
		perIntent := map[string]bool{}
		for _, id := range ids {
			if h := hostOf[id]; h != "" {
				perIntent[h] = true
			}
		}
		for h := range perIntent {
			counts[h]++
		}
	}
	return formatRunningByHost(counts)
}

// huntPriorLines returns the top hunt-memory prior lines for the handover
// digest, but only when memory is wired on this ToolSet; any failure degrades
// to no priors (the digest section is simply absent), matching the other
// best-effort overview sections.
func (t *ToolSet) huntPriorLines() []string {
	if t.huntMemory == nil {
		return nil
	}
	clusters, err := t.huntMemory.SearchHuntMemoryClusters(context.Background(),
		db.HuntMemoryQuery{Limit: handoverMaxPriors})
	if err != nil || len(clusters) == 0 {
		return nil
	}
	return huntPriorLines(clusters)
}

func inheritedMap(m map[string]any, sourceTaskID int64) map[string]any {
	m["source_task_id"] = sourceTaskID
	m["inherited"] = true
	return m
}

const (
	relatedOverviewTotalTextRunes      = 48_000
	relatedOverviewMaxTextPerSource    = 8_000
	relatedOverviewMaxGoalsPerSource   = 8
	relatedOverviewMaxHintsPerSource   = 6
	relatedOverviewMaxFactsPerSource   = 12
	relatedOverviewMaxFindingsPerTask  = 6
	relatedOverviewMaxIntentsPerTask   = 8
	relatedOverviewMaxScopePerSource   = 12
	relatedOverviewMaxDigestsPerSource = 6

	// Caps for the task's own scope block in graph_overview's coverage: the
	// boundary summary is carried every planning round, so both the task's
	// scope rows and each company's expanded rules are bounded.
	taskScopeMaxOverviewRows = 50
	taskScopeMaxCompanyRules = 200
)

// overviewTextBudget bounds inherited prompt text while preserving a fair slice
// for every direct source. Full evidence remains available through the on-demand
// read tools, so truncation here does not discard persisted blackboard data.
type overviewTextBudget struct {
	remaining int
	truncated bool
}

func relatedOverviewBudgetForSources(sourceCount int) int {
	if sourceCount <= 0 {
		return 0
	}
	if sourceCount > db.MaxTaskSourceCount {
		sourceCount = db.MaxTaskSourceCount
	}
	perSource := relatedOverviewTotalTextRunes / sourceCount
	if perSource > relatedOverviewMaxTextPerSource {
		perSource = relatedOverviewMaxTextPerSource
	}
	return perSource
}

func (b *overviewTextBudget) take(value any, fieldLimit int) string {
	var text string
	switch value := value.(type) {
	case string:
		text = strings.TrimSpace(value)
	case nil:
		return ""
	default:
		text = strings.TrimSpace(fmt.Sprint(value))
	}
	if text == "" {
		return ""
	}
	if b.remaining <= 0 || fieldLimit <= 0 {
		b.truncated = true
		return ""
	}
	runes := []rune(text)
	limit := fieldLimit
	if limit > b.remaining {
		limit = b.remaining
	}
	if len(runes) > limit {
		b.truncated = true
		if limit == 1 {
			text = "…"
		} else {
			text = string(runes[:limit-1]) + "…"
		}
		runes = []rune(text)
	}
	b.remaining -= len(runes)
	return text
}

func recentTerminalIntents(store *db.ExplorationStore, limit int) []*db.Node {
	if limit <= 0 {
		return []*db.Node{}
	}
	const batch = 300
	cursor := int64(0)
	out := make([]*db.Node, 0, limit)
	for len(out) < limit {
		page, more, err := store.ListByKindPage(db.KindIntent, cursor, batch)
		if err != nil || len(page) == 0 {
			break
		}
		for _, intent := range page {
			switch intent.State {
			case "done", "blocked", "exhausted", "stopped":
				out = append(out, intent)
			}
			if len(out) >= limit {
				break
			}
		}
		if !more {
			break
		}
		cursor = page[len(page)-1].ID
	}
	return out
}

// relatedTaskOverviews distills persistent blackboard state from direct source
// tasks. It intentionally reads each source's local store methods, never its own
// related sources, so inheritance is one level only.
func (t *ToolSet) relatedTaskOverviews() []map[string]any {
	sources, err := t.ts.DirectSourceStores()
	if err != nil {
		return []map[string]any{}
	}
	if len(sources) > db.MaxTaskSourceCount {
		sources = sources[:db.MaxTaskSourceCount]
	}
	perSourceTextBudget := relatedOverviewBudgetForSources(len(sources))
	out := make([]map[string]any, 0, len(sources))
	for _, source := range sources {
		ts := source.Store
		// §2 cross-task: render the source task's OWN folded view — fold out the
		// members it has already folded, and surface its cold_digests read-only.
		hidden := hiddenMembersFor(ts)
		budget := overviewTextBudget{remaining: perSourceTextBudget}
		item := map[string]any{
			"source_task_id": source.Task.TaskID,
			"inherited":      true,
			"task": map[string]any{
				"description": budget.take(source.Task.Description, 800),
				"goal":        budget.take(source.Task.Goal, 800),
				"status":      source.Task.Status,
			},
		}
		stats, statsErr := ts.Stats()

		edges, _ := ts.Edges(5000)
		parentsOf := map[int64][]int64{}
		yieldsOf := map[int64][]int64{}
		factFrom := map[int64]int64{}
		for _, edge := range edges {
			switch edge.Rel {
			case db.RelDerivedFrom, db.RelSpawns:
				parentsOf[edge.To] = append(parentsOf[edge.To], edge.From)
			case db.RelYields:
				yieldsOf[edge.From] = append(yieldsOf[edge.From], edge.To)
				factFrom[edge.To] = edge.From
			}
		}

		goals, _ := ts.ListByKind(db.KindGoal, relatedOverviewMaxGoalsPerSource)
		goalSummary := make([]map[string]any, 0, len(goals))
		for _, goal := range goals {
			var payload map[string]any
			_ = json.Unmarshal(goal.Payload, &payload)
			goalSummary = append(goalSummary, inheritedMap(map[string]any{
				"id": goal.ID, "state": goal.State, "text": budget.take(payload["text"], 400),
			}, source.Task.TaskID))
		}
		item["goals"] = goalSummary

		hints, _ := ts.ListByKind(db.KindHint, relatedOverviewMaxHintsPerSource)
		hintSummary := make([]map[string]any, 0, len(hints))
		for _, hint := range hints {
			var payload map[string]any
			_ = json.Unmarshal(hint.Payload, &payload)
			hintSummary = append(hintSummary, inheritedMap(map[string]any{
				"id": hint.ID, "state": hint.State, "text": budget.take(payload["text"], 400),
			}, source.Task.TaskID))
		}
		item["hints"] = hintSummary

		facts, _ := ts.ListByKind(db.KindFact, relatedOverviewMaxFactsPerSource)
		findings, _ := ts.ListByKind(db.KindFinding, relatedOverviewMaxFindingsPerTask)
		intentNodes, _ := ts.ListByKind(db.KindIntent, 300)
		terminalIntent := make(map[int64]bool, len(intentNodes))
		for _, intent := range intentNodes {
			terminalIntent[intent.ID] = inheritedIntentSummaryState(intent.State)
		}
		item["facts"] = len(facts)
		item["findings"] = len(findings)
		if statsErr == nil {
			item["facts"] = stats[db.KindFact]
			item["findings"] = stats[db.KindFinding]
			if stats[db.KindGoal] > len(goals) || stats[db.KindHint] > len(hints) ||
				stats[db.KindFact] > len(facts) || stats[db.KindFinding] > len(findings) {
				budget.truncated = true
			}
		}
		recentFindings := make([]map[string]any, 0, len(findings))
		for _, finding := range findings {
			entry := inheritedMap(compactFinding(finding), source.Task.TaskID)
			entry["summary"] = budget.take(entry["summary"], 400)
			recentFindings = append(recentFindings, entry)
		}
		item["recent_findings"] = recentFindings
		recentFacts := make([]map[string]any, 0, len(facts))
		for _, fact := range facts {
			if hidden(fact.ID) {
				continue // folded into this source's cold_digests — shown there (§2/§6.2)
			}
			m := inheritedMap(compactNode(fact), source.Task.TaskID)
			m["summary"] = budget.take(m["summary"], 400)
			if from := factFrom[fact.ID]; from > 0 && terminalIntent[from] {
				m["from_intent"] = from
			}
			var payload map[string]any
			if json.Unmarshal(fact.Payload, &payload) == nil {
				if confidence, ok := payload["confidence"].(string); ok && confidence != "" {
					m["confidence"] = confidence
				}
			}
			recentFacts = append(recentFacts, m)
		}
		item["recent_facts"] = recentFacts

		recentDoneRaw := recentTerminalIntents(ts, relatedOverviewMaxIntentsPerTask)
		recentDone := recentDoneRaw[:0] // in-place filter: drop this source's folded intents (§2)
		for _, intent := range recentDoneRaw {
			if hidden(intent.ID) {
				continue
			}
			recentDone = append(recentDone, intent)
		}
		for _, intent := range recentDone {
			intent.Inherited = true
			intent.SourceTaskID = source.Task.TaskID
		}
		intentResults := compactIntents(recentDone, parentsOf, yieldsOf)
		for i, intent := range recentDone {
			intentResults[i]["summary"] = budget.take(intentResults[i]["summary"], 400)
			acts, _, err := ts.ActivityPageForTerminalIntent(intent.ID, 0, 20)
			if err != nil {
				continue
			}
			var resultSummary, textFallback string
			for _, activity := range acts {
				switch activity.Kind {
				case "result":
					resultSummary = activity.Summary
				case "text":
					textFallback = activity.Summary
				}
			}
			if resultSummary == "" {
				resultSummary = textFallback
			}
			if resultSummary != "" {
				intentResults[i]["result_summary"] = budget.take(resultSummary, 800)
			}
		}
		item["recent_intent_results"] = intentResults
		// §2 cross-task: the source task's folded cold region, read-only, newest-member
		// first & capped like the current task's. Members (and overflow digests) are
		// resolvable via expand_digest(id)/node_detail(id), which search source tasks.
		if cds, more := coldDigestsRecent(ts, relatedOverviewMaxDigestsPerSource); len(cds) > 0 {
			for _, cd := range cds {
				cd["inherited"] = true
				cd["source_task_id"] = source.Task.TaskID
			}
			item["cold_digests"] = cds
			if len(more) > 0 {
				item["cold_digests_more"] = more // ids of the older digests that were cut off; expand with expand_digest(id)
			}
		}
		if statsErr == nil {
			item["node_stats"] = stats
		}

		if t.as != nil {
			if scopeRows, err := t.as.ListTaskScope(source.Task.TaskID); err == nil && len(scopeRows) > 0 {
				scopeCount := len(scopeRows)
				if len(scopeRows) > relatedOverviewMaxScopePerSource {
					scopeRows = scopeRows[:relatedOverviewMaxScopePerSource]
					budget.truncated = true
				}
				scope := make([]map[string]any, 0, len(scopeRows))
				for _, row := range scopeRows {
					entry := map[string]any{"kind": row.Kind, "source": budget.take(row.Source, 300)}
					switch {
					case row.Domain != "":
						entry["value"] = budget.take(row.Domain, 400)
					case row.Net != "":
						entry["value"] = budget.take(row.Net, 400)
					case row.Value != "":
						entry["value"] = budget.take(row.Value, 400)
					case row.CompanyID != nil:
						entry["company_id"] = *row.CompanyID
					}
					scope = append(scope, entry)
				}
				item["asset_scope"] = scope
				item["asset_scope_count"] = scopeCount
			}
			if coverage, err := t.as.TaskCoverage(source.Task.TaskID, source.Task.ExplorationID); err == nil {
				item["asset_coverage"] = map[string]any{
					"denominator": coverage.Denominator,
					"tested":      coverage.Tested,
					"pct":         coverage.Pct,
					"by_type":     coverage.ByType,
				}
			}
		}
		if budget.truncated {
			item["summary_truncated"] = true
		}
		out = append(out, item)
	}
	return out
}

func inheritedIntentSummaryState(state string) bool {
	switch state {
	case "done", "blocked", "exhausted", "stopped":
		return true
	default:
		return false
	}
}

// compactNode distills any exploration node to id + summary + state, dropping the
// big detail/evidence (fetch that on demand via node_detail). Fact nodes keep
// their semantic trust metadata additively (confidence, provenance, source and
// conflict/supersession/retraction markers): node state "confirmed" is lifecycle
// bookkeeping, not evidence that a claim was verified (F-L07).
func compactNode(n *db.Node) map[string]any {
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	m := map[string]any{"id": n.ID, "state": n.State, "summary": p["summary"]}
	if n.Kind == db.KindFact {
		for _, k := range []string{"confidence", "provenance", "source", "provenance_note", "superseded_by", "supersedes", "contradicted_by", "conflicts_with"} {
			if v, ok := p[k]; ok && v != nil && v != "" {
				m[k] = v
			}
		}
		if r, ok := p["retracted"].(bool); ok && r {
			m["retracted"] = true
		}
	}
	if n.Inherited {
		inheritedMap(m, n.SourceTaskID)
	}
	return m
}

// compactFinding is compactNode plus the vuln-specific vulnclass/severity.
func compactFinding(n *db.Node) map[string]any {
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	m := map[string]any{"id": n.ID, "state": n.State, "summary": p["summary"]}
	if n.Inherited {
		inheritedMap(m, n.SourceTaskID)
	}
	if vc, ok := p["vulnclass"]; ok && vc != nil && vc != "" {
		m["vulnclass"] = vc
	}
	if sv, ok := p["severity"]; ok && sv != nil && sv != "" {
		m["severity"] = sv
	}
	return m
}

func (t *ToolSet) listFindings() actool.CoreTool {
	return t.readExpTool("list_findings", "List the registered findings of this task and its directly linked tasks (compact: id+finding_id+task_id+intent_id+vulnclass+severity+summary+state+triage_status). triage_status is the authoritative triage verdict: only confirmed/resolved/fixed/risk_accepted are deliverable; needs_evidence/quarantined/duplicate/pending are not yet confirmed. Linked-task entries carry source_task_id/inherited=true and are read-only. Use list_facts for ordinary exploration facts and node_detail(id) for details.",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			f, _ := t.ts.ListByKindWithSources(db.KindFinding, 500)
			if err := t.ts.PopulateFindingTrafficIDs(f); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			intentOf, _ := t.ts.FindingIntentsWithSources() // finding id -> the intent id that produced it
			escalations, _ := t.ts.EscalationByNode()
			taskID := t.taskID
			if taskID <= 0 {
				taskID, _ = t.ts.TaskID()
			}
			out := make([]map[string]any, 0, len(f))
			for _, n := range f {
				m := compactFinding(n)
				if n.FindingID > 0 {
					m["finding_id"], m["finding_node_id"], m["traffic_count"] = n.FindingID, n.ID, n.TrafficCount
					// The payload state is not the triage verdict; surface the real status
					// so a quarantined/needs_evidence/duplicate finding cannot be mistaken
					// for a confirmed vulnerability.
					if st, found, serr := t.ts.FindingStatusForNode(n.ID); serr == nil && found && st != "" {
						m["triage_status"] = st
					}
				}
				if n.Inherited {
					m["task_id"] = n.SourceTaskID
				} else {
					m["task_id"] = taskID
				}
				if iid, ok := intentOf[n.ID]; ok {
					m["intent_id"] = iid
				}
				if e := escalations[n.ID]; e != nil {
					m["escalation_status"] = e.Status
					m["escalation_hypothesis"] = e.Hypothesis
					m["escalated_from_severity"] = e.FromSeverity
				}
				out = append(out, m)
			}
			return jsonResult(out)
		})
}

// factsPageSize is the default page size for list_facts. Facts pile up on long
// tasks; returning all of them at once (the old behaviour) could blow up the
// context, so default to the newest page and let the agent page/filter for more.
const factsPageSize = 20

func (t *ToolSet) listFacts() actool.CoreTool {
	return t.readExpTool("list_facts", "Page through the [exploration facts/conclusions] of this task and its directly linked tasks, newest first (compact: id+summary+state plus confidence, provenance, source and conflict/supersession/retraction markers when present; state is lifecycle bookkeeping, so check confidence/provenance before trusting a claim — inferred+unverified facts are not verified. Long summaries are truncated, use node_detail(id) for the full text). All parameters are optional: limit (default 20, max 100), before (cursor; pass the next_before from the previous page to get an older page; omitted/0 = the newest page), q (filter by summary keyword). Returns {facts, total, has_more, next_before}: total is the filtered count, and when has_more=true keep paging with next_before. Linked-task entries carry source_task_id/inherited=true and are read-only. See list_findings for vulnerabilities.",
		obj(map[string]any{
			"limit":              intp("Number of entries to return, default 20, max 100"),
			"before":             intp("Paging cursor: return only older facts whose id is below this value; omitted or 0 = the newest page"),
			"q":                  str("Filter by keyword in the fact summary (case-insensitive); omitted = no filtering"),
			"include_superseded": map[string]any{"type": "boolean", "description": "Include superseded/retracted historical facts (default false: current memory only)"},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Limit             int    `json:"limit"`
				Before            int64  `json:"before"`
				Q                 string `json:"q"`
				IncludeSuperseded bool   `json:"include_superseded"`
			}
			_ = json.Unmarshal(in, &a)
			limit := a.Limit
			if limit <= 0 {
				limit = factsPageSize
			}
			if limit > 100 {
				limit = 100
			}
			var (
				f       []*db.Node
				hasMore bool
				total   int
				err     error
			)
			if a.IncludeSuperseded {
				f, hasMore, total, err = t.ts.ListByKindPageWithSources(db.KindFact, a.Before, limit, strings.TrimSpace(a.Q))
			} else {
				f, hasMore, total, err = t.ts.ListCurrentFactsPageWithSources(a.Before, limit, strings.TrimSpace(a.Q))
			}
			if err != nil {
				return actool.Result{}, err
			}
			out := make([]map[string]any, 0, len(f))
			skippedDrift := 0
			for _, n := range f {
				// Legacy rows: auto "State drift detected" snapshots are not facts the
				// planner should page through (the live state_drift block stays in
				// graph_overview.http_traffic). Hidden unless explicitly searched.
				if a.Q == "" && factIsStateDrift(n) {
					skippedDrift++
					continue
				}
				out = append(out, compactFact(n))
			}
			res := map[string]any{"facts": out, "total": total - skippedDrift, "has_more": hasMore}
			if hasMore && len(f) > 0 {
				res["next_before"] = f[len(f)-1].ID // pass it back to get the next page (older)
			}
			return jsonResult(res)
		})
}

// factIsStateDrift reports whether a fact is an auto-recorded state-drift
// snapshot (payload subtype state_drift) rather than a recorded conclusion.
func factIsStateDrift(n *db.Node) bool {
	if n == nil || len(n.Payload) == 0 {
		return false
	}
	var p struct {
		Subtype string `json:"subtype"`
	}
	return json.Unmarshal(n.Payload, &p) == nil && p.Subtype == FactSubtypeStateDrift
}

// factSummaryMax caps a fact summary in list_facts output. Facts carry one-line
// conclusions, but nothing enforces brevity; a runaway summary must not bloat a
// whole page. Full text stays available via node_detail(id).
const factSummaryMax = 160

// compactFact is compactNode with the summary rune-capped for list_facts, so a
// page of facts stays bounded regardless of how long any single summary grew.
func compactFact(n *db.Node) map[string]any {
	m := compactNode(n)
	if s, ok := m["summary"].(string); ok && len([]rune(s)) > factSummaryMax {
		m["summary"] = string([]rune(s)[:factSummaryMax]) + "…"
		m["summary_truncated"] = true
	}
	return m
}

func (t *ToolSet) nodeDetail() actool.CoreTool {
	return t.readExpTool("node_detail", "Fetch the full content of an [exploration graph node] of this task or a directly linked task by id. Inherited nodes carry source_task_id/inherited=true and are read-only. Limited to exploration node ids returned by list_facts/list_findings/graph_overview; for assets use list_assets.",
		obj(map[string]any{"id": idp("exploration graph node id (not an asset id)")}, "id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ID json.RawMessage `json:"id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.ID)
			if id <= 0 {
				return actool.Errorf("id is required"), nil
			}
			n, err := t.ts.GetNodeWithSources(id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if n == nil {
				return actool.Errorf(fmt.Sprintf("exploration node %d not found. If you meant an asset, use list_assets (assets and exploration nodes are different id spaces, so an asset id cannot be passed to node_detail).", id)), nil
			}
			if err := t.ts.PopulateFindingTrafficIDs([]*db.Node{n}); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(n) // full payload incl. detail / evidence, plus explicit finding IDs
		})
}

// --- planner write tools ---

// gistMaxRunes bounds a node gist (intent summary / hint text) under the
// 3-layer node contract (P3): overviews and planner context render the gist
// only, so it must stay a short single line; the full detail belongs in the
// detail payload field and is fetched on demand via node_detail.
const gistMaxRunes = 280

// validateGist enforces the gist contract for one field: required, single
// line, at most gistMaxRunes runes. Violations point at the detail field so
// the caller can move the overflow there instead of truncating silently.
func validateGist(field, s string) error {
	if strings.TrimSpace(s) == "" {
		return fmt.Errorf("%s cannot be empty: keep it a short single-line gist (≤280 runes) and put the full detail in the detail field", field)
	}
	if strings.ContainsAny(s, "\n\r") {
		return fmt.Errorf("%s must be a single line (≤280 runes): move the full detail into the detail field", field)
	}
	if n := utf8.RuneCountInString(s); n > gistMaxRunes {
		return fmt.Errorf("%s is %d runes: gist must be ≤280 runes; move the rest into the detail field", field, n)
	}
	return nil
}

// competingHypothesisIDsFor returns up to 5 real hypothesis ids that compete
// with the intent's own hypothesis: other hypotheses on the same question_key
// when one is known, else the task's other live (proposed/queued/testing)
// hypotheses. Used to fill competing_hypothesis_ids when the caller left it
// empty although alternatives exist, instead of refusing the whole add_intent.
func (t *ToolSet) competingHypothesisIDsFor(expMap map[string]any, linkedID int64) []int64 {
	if t == nil || t.ts == nil || t.ts.DB() == nil || t.taskID <= 0 {
		return nil
	}
	hs, err := t.ts.DB().TaskHypotheses(context.Background(), t.taskID, 100)
	if err != nil {
		return nil
	}
	qk, _ := expMap["question_key"].(string)
	qk = strings.TrimSpace(qk)
	if qk == "" && linkedID > 0 {
		for _, h := range hs {
			if h.ID == linkedID {
				qk = strings.TrimSpace(h.QuestionKey)
				break
			}
		}
	}
	var same, live []int64
	for _, h := range hs {
		if h.ID == linkedID {
			continue
		}
		if qk != "" && strings.TrimSpace(h.QuestionKey) == qk {
			same = append(same, h.ID)
		}
		switch h.State {
		case "proposed", "queued", "testing":
			live = append(live, h.ID)
		}
	}
	pick := same
	if len(pick) == 0 {
		pick = live
	}
	if len(pick) > 5 {
		pick = pick[:5]
	}
	return pick
}

// intentItem is one exploration direction of add_intent, in batch or single form.
type intentItem struct {
	Summary   string            `json:"summary"`
	Detail    string            `json:"detail"`
	AssetIDs  []json.RawMessage `json:"asset_ids"`
	ParentIDs []json.RawMessage `json:"parent_ids"`
	Priority  int               `json:"priority"`
	// Optional expected-value inputs. The store scores every intent from these (or from the
	// class prior when omitted) and orders the frontier by the score, so the cheap
	// high-payout direction is claimed first.
	VulnClass           string  `json:"vuln_class"`
	PayoutUSD           float64 `json:"expected_payout_usd"`
	Likelihood          float64 `json:"likelihood"`
	CostUnits           float64 `json:"cost_units"`
	Grounded            bool    `json:"grounded"`
	EscalationFindingID int64   `json:"escalation_finding_id"`
	// FollowUpFindingID ties a dispatch to an open triage_feedback entry (the
	// triager's suggested next test): the feedback disposition becomes "acted".
	FollowUpFindingID        int64  `json:"follow_up_finding_id"`
	EscalationHypothesis     string `json:"escalation_hypothesis"`
	ExpectedImpact           string `json:"expected_impact"`
	Tier                     string `json:"tier"`
	ContinuationCheckpointID int64  `json:"continuation_checkpoint_id"`
	// Hypothesis linkage: a closed hypothesis blocks variants of itself unless both
	// new_evidence and reopen_reason are supplied, which reopens it. Variants are
	// matched by shared coordinates (hypotheses.id, canonical route or input), not text.
	HypothesisID json.RawMessage `json:"hypothesis_id"`
	RouteID      json.RawMessage `json:"route_id"`
	InputID      json.RawMessage `json:"input_id"`
	NewEvidence  string          `json:"new_evidence"`
	ReopenReason string          `json:"reopen_reason"`
	// Structured experiment metadata (US4): required on the planner path,
	// optional for legacy/worker/human callers (flagged legacy_unstructured).
	Experiment json.RawMessage `json:"experiment"`
	GoalID     json.RawMessage `json:"goal_id"`
	// Threat-model citation + intent kind: every direction should name the model
	// row it tests and what kind of work it is (recon|matrix|browser|exploit|followup) so
	// the planner can balance enumeration against depth.
	ModelRef string `json:"model_ref"`
	Kind     string `json:"kind"`
	// Role selects a code-owned worker role contract (surface-mapping,
	// threat-modeling, code-audit, dynamic-testing, candidate-verification).
	Role string `json:"role"`
}

// normalizeIntentKind canonicalizes the optional intent kind.
func normalizeIntentKind(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return "", nil
	case "recon", "reconnaissance", "discovery":
		return "recon", nil
	case "matrix", "sweep", "enumeration":
		return "matrix", nil
	case "exploit", "exploitation", "chain":
		return "exploit", nil
	case "followup", "follow-up", "follow_up":
		return "followup", nil
	case "browser", "browse", "walk", "browser-walk", "browser_walk", "browser-explore", "browser_explore":
		return "browser", nil
	}
	return "", fmt.Errorf("kind must be recon, matrix, browser, exploit or followup")
}

// addOneIntent creates one intent node and links its upstream lineage, returning the id.
// Constraint: an intent can only anchor on confirmed knowledge - every parent_id must be an
// existing fact/finding node (it cannot hang off another intent/goal/hint). A brand-new top-level direction leaves parent_ids empty and falls back to the origin fact.
// This way "every intent links to a fact node and is discovery-driven rather than invented" is enforced from the creation path.
func (t *ToolSet) addOneIntent(it intentItem) (int64, bool, error) {
	// 3-layer contract (P3): a summary over the gist cap is not rejected — the
	// overflow moves into detail instead, so a verbose planner call does not burn
	// a round-trip on "summary is N runes: gist must be ≤280 runes". The full
	// original text is preserved.
	it.Summary, it.Detail = foldHintGist(it.Summary, it.Detail)
	if err := validateGist("summary", it.Summary); err != nil {
		return 0, false, err
	}
	// AG-7: validate the closed-hypothesis guard without side effects. The
	// reopen (if any) is committed below only after the intent node exists,
	// so a validation failure further down (bad parent, asset-intercept,
	// duplicate) leaves the hypothesis untouched.
	reopenTarget, err := t.closedHypothesisReopenTarget(pid(it.HypothesisID), pid(it.RouteID), pid(it.InputID), it.VulnClass, it.NewEvidence, it.ReopenReason)
	if err != nil {
		return 0, false, err
	}
	// Validate the anchors first (before creating the node, so a bad anchor does not leave an orphan intent).
	parents := pidList(it.ParentIDs)
	for _, pidv := range parents {
		n, err := t.ts.GetNodeWithSources(pidv)
		if err != nil || n == nil {
			return 0, false, fmt.Errorf("parent_id %d does not exist in this task or a directly linked task: parent_ids must be ids of existing [fact/finding] nodes; for a brand-new top-level direction leave parent_ids empty", pidv)
		}
		if n.Kind != db.KindFact && n.Kind != db.KindFinding {
			return 0, false, fmt.Errorf("parent_id %d is a %q node and cannot anchor an intent: an intent can only anchor on confirmed [fact/finding] nodes, not on intents/goals/hints; for a brand-new top-level direction leave parent_ids empty", pidv, n.Kind)
		}
	}
	priority := it.Priority
	if priority == 0 {
		priority = 5
	}
	anchors := pidList(it.AssetIDs)
	// Asset interception: if an asset bound to the intent hits a system asset-intercept rule, the intent may not be dispatched.
	if t.as != nil && len(anchors) > 0 {
		hits, err := t.as.CheckAssetsIntercept(t.taskID, anchors)
		if err != nil {
			return 0, false, fmt.Errorf("asset interception check failed: %w", err)
		}
		if len(hits) > 0 {
			var b strings.Builder
			fmt.Fprintf(&b, "the assets bound to intent \"%s\" failed the test-scope check; stop testing the related assets:", it.Summary)
			for _, h := range hits {
				fmt.Fprintf(&b, "\n - %s", h.Describe())
			}
			return 0, false, fmt.Errorf("%s", b.String())
		}
	}
	// Anchor authorization: the worker does not re-check asset_ids before probing, so
	// an intent bound to a foreign asset id IS a probe of that asset. Validated live
	// on the vulnbank task where the planner copied AIG/Visa asset ids from other tasks
	// into intents; pre-run auto-scope then made them look in-scope and 7 requests
	// went out to a real AIG host. Reject here, with the explicit way to widen scope.
	if t.as != nil && len(anchors) > 0 {
		assets, err := t.as.GetByIDs(anchors)
		if err != nil {
			return 0, false, fmt.Errorf("asset lookup for asset_ids failed: %w", err)
		}
		byID := make(map[int64]*db.Asset, len(assets))
		for _, a := range assets {
			byID[a.ID] = a
		}
		var missing, foreign []string
		for _, id := range anchors {
			a := byID[id]
			if a == nil {
				missing = append(missing, strconv.FormatInt(id, 10))
				continue
			}
			host := a.ScopeHost()
			if host == "" {
				continue // app/company/icp assets: no network host to authorize
			}
			allowed, err := t.as.TaskAllowsHostAuthorized(t.taskID, host)
			if err != nil {
				return 0, false, fmt.Errorf("scope check for asset_id %d (%s) failed: %w", id, host, err)
			}
			if !allowed {
				foreign = append(foreign, fmt.Sprintf("%d (%s)", id, host))
			}
		}
		if len(missing) > 0 {
			return 0, false, fmt.Errorf("asset_ids [%s] do not exist: use ids returned by list_assets/list_untested_assets/insert_assets for THIS task", strings.Join(missing, ", "))
		}
		if len(foreign) > 0 {
			return 0, false, fmt.Errorf("asset_ids [%s] are outside this task's authorized scope and cannot be targeted: if the host is genuinely in scope, declare it first with add_task_scope (kind=root_domain/subdomain/ip/cidr); otherwise drop these ids and target this task's own assets", strings.Join(foreign, ", "))
		}
	}
	payload := map[string]any{"summary": it.Summary}
	if it.FollowUpFindingID > 0 {
		payload["follow_up_finding_id"] = it.FollowUpFindingID
	}
	if strings.TrimSpace(it.Detail) != "" {
		payload["detail"] = it.Detail // full detail lives here; overviews render summary only (P3)
	}
	if len(anchors) > 0 {
		payload["asset_ids"] = anchors
	}
	// Expected-value inputs: they are stored on the payload so the score stays re-derivable
	// and auditable (see db.IntentValueOf), never only baked into a number.
	//
	// The class is also DERIVED when the planner omits it. Measured on the live install: 579
	// intents, zero with a class, so every direction scored on the same default prior and the
	// EV ordering was inert. The source is recorded so the estimate stays auditable and the
	// compliance rate is measurable (db.IntentClassCompliance).
	class := db.NormalizeIntentClass(it.VulnClass)
	classSource := "planner"
	if class == "" {
		if derived := db.IntentClassFromSummary(it.Summary); derived != "" {
			class, classSource = derived, "derived-from-summary"
		}
	}
	if class != "" {
		payload["vuln_class"] = class
		payload["vuln_class_source"] = classSource
	}
	if it.PayoutUSD > 0 {
		payload["expected_payout_usd"] = it.PayoutUSD
	}
	if it.EscalationFindingID <= 0 {
		// Measured live: the planner sometimes writes "escalation_finding_id: N" as
		// prose in the summary instead of the structured field, so the worker's
		// escalation guidance (which keys off the payload field) never triggered.
		if id, hypothesis := db.IntentEscalationFromSummary(it.Summary); id > 0 {
			it.EscalationFindingID = id
			if strings.TrimSpace(it.EscalationHypothesis) == "" {
				it.EscalationHypothesis = hypothesis
			}
			payload["escalation_source"] = "derived-from-summary"
		}
	}
	if it.EscalationFindingID > 0 {
		payload["escalation_finding_id"] = it.EscalationFindingID
	}
	if it.EscalationHypothesis != "" {
		payload["escalation_hypothesis"] = it.EscalationHypothesis
	}
	if it.ExpectedImpact != "" {
		payload["expected_impact"] = it.ExpectedImpact
	}
	if it.Likelihood > 0 {
		payload["likelihood"] = it.Likelihood
	}
	if it.CostUnits > 0 {
		payload["cost_units"] = it.CostUnits
	}
	if it.Grounded {
		payload["grounded"] = true
	}
	if gid := pid(it.GoalID); gid > 0 {
		payload["goal_id"] = gid
	}
	if ref := strings.TrimSpace(it.ModelRef); ref != "" {
		payload["model_ref"] = ref
	}
	intentKind, kerr := normalizeIntentKind(it.Kind)
	if kerr != nil {
		return 0, false, kerr
	}
	it.Kind = intentKind
	if intentKind != "" {
		payload["kind"] = intentKind
	}
	if strings.TrimSpace(it.Role) != "" {
		role := normalizeIntentRole(it.Role)
		if role == "" {
			return 0, false, fmt.Errorf("role must be surface-mapping, threat-modeling, code-audit, dynamic-testing or candidate-verification")
		}
		it.Role = role
		payload["role"] = role
	}
	applyDepthIntentTier(&it)
	for k, v := range buildCanonicalIntentPayloadFields(it) {
		payload[k] = v
	}
	if len(it.Experiment) > 0 && string(it.Experiment) != "null" {
		var expMap map[string]any
		if err := json.Unmarshal(it.Experiment, &expMap); err != nil {
			return 0, false, fmt.Errorf("experiment must be a JSON object: %v", err)
		}
		payload["experiment"] = expMap
	}
	// Experiment metadata: planner-path requires the structured fields; legacy
	// callers may omit them and are accepted+flagged legacy_unstructured.
	{
		alternativesExist := false
		if expMap, ok := payload["experiment"].(map[string]any); ok {
			if qk, _ := expMap["question_key"].(string); strings.TrimSpace(qk) != "" && t.ts != nil && t.ts.DB() != nil && t.taskID > 0 {
				var n int
				if qerr := t.ts.DB().QueryRowContext(context.Background(), `SELECT count(*) FROM hypotheses WHERE task_id=$1 AND question_key=$2`, t.taskID, strings.TrimSpace(qk)).Scan(&n); qerr == nil && n > 1 {
					alternativesExist = true
				}
			}
			// Hypothesis linkage also implies competing explanations exist.
			if pid(it.HypothesisID) > 0 {
				alternativesExist = true
			}
		}
		// Competing hypotheses: when alternatives exist (same question_key or a
		// linked hypothesis) but the caller left competing_hypothesis_ids empty,
		// fill it with the other hypotheses on the same question_key (or the
		// task's other live hypotheses) instead of refusing the whole batch.
		// The ids are real ledger rows, nothing is invented.
		if alternativesExist && t.ts != nil && t.ts.DB() != nil && t.taskID > 0 {
			if expMap, ok := payload["experiment"].(map[string]any); ok {
				if existing, _ := expMap["competing_hypothesis_ids"].([]any); len(existing) == 0 {
					if ids := t.competingHypothesisIDsFor(expMap, pid(it.HypothesisID)); len(ids) > 0 {
						expMap["competing_hypothesis_ids"] = ids
					}
				}
			}
		}
		plannerPath := t.worker == "planner"
		exp, perr := db.PrepareIntentExperimentPayload(payload, plannerPath, alternativesExist)
		if perr != nil {
			return 0, false, perr
		}
		chainExempt := it.EscalationFindingID > 0 || it.FollowUpFindingID > 0 || it.ContinuationCheckpointID > 0 ||
			intentKind == "exploit" || intentKind == "recon" || intentKind == "browser"
		if plannerPath && db.IsLowYieldIntentClass(class) && !chainExempt && (exp == nil || strings.TrimSpace(exp.NegativeControl) == "") {
			return 0, false, fmt.Errorf("low-yield class %q requires experiment.negative_control (the same request without the suspect input/parameter, or a correctly authorized owner baseline) and a falsifiable hypothesis; alternatively dispatch an impact-bearing class", class)
		}
	}
	if t.ts != nil {
		if existing, lerr := t.ts.ListByKind(db.KindIntent, 150); lerr == nil {
			// Idempotent retry: an interrupted add_intent (the planner round timeout
			// cuts the tool call) leaves the rows created but the result lost; the
			// planner retries the same batch. The identical summary returns the
			// existing id instead of a duplicate error (r7: 4 interrupted calls, ~10
			// duplicate refusals, one round reported "all four refused" while two had
			// been created).
			if sameID, ok := activeIntentByExactSummary(it.Summary, existing); ok {
				return sameID, true, nil
			}
			if class != "" && len(anchors) > 0 && it.EscalationFindingID <= 0 {
				if dupID, isDup := isDuplicateActiveIntent(class, it.Summary, anchors, it.EscalationFindingID, it.FollowUpFindingID, existing); isDup {
					return 0, false, fmt.Errorf("duplicate of active intent #%d (%s on the same asset_ids is already open or running); wait for it to settle or target a distinct asset/class", dupID, class)
				}
			}
		}
	}
	// Anti-tunnel caps (planner only): one active escalation per finding, at most
	// two escalation intents in total, and while the coverage matrix still lists
	// pending classes no new intent on an already-covered class / crowded class.
	if gerr := t.plannerDispatchGuard(class, it.EscalationFindingID, it.FollowUpFindingID, it.ContinuationCheckpointID, intentKind); gerr != nil {
		return 0, false, gerr
	}
	id, err := t.ts.AddIntent(payload, priority, anchors, "planner")
	if err != nil {
		return 0, false, err
	}
	// Acting on a triage_feedback entry: the dispatched intent closes the lead.
	if it.FollowUpFindingID > 0 {
		_ = t.markTriageFeedbackDisposition(it.FollowUpFindingID, "acted", "", id)
	}
	// upstream lineage: link each (validated) fact/finding parent → this intent, so
	// "multiple facts combine into one new intent" is expressible.
	for _, parent := range parents {
		_ = t.ts.Link(parent, db.RelDerivedFrom, id)
	}
	// a top-level intent (no explicit parent) connects to the origin fact, so every
	// intent still traces back to a fact node — at task start the only fact is the
	// origin, and the first intents derive from it.
	if len(parents) == 0 {
		if origin, _ := t.ts.OriginFactID(); origin > 0 {
			_ = t.ts.Link(origin, db.RelDerivedFrom, id)
		}
	}
	// AG-7: the intent now exists — commit the hypothesis reopen that
	// validation approved. (If this write fails the intent still stands;
	// the caller sees the error and the duplicate-intent guard makes a
	// retry safe, while the hypothesis simply stays closed for upsert.)
	if reopenTarget != nil && t.ts.DB() != nil {
		if _, rerr := t.ts.DB().ReopenHypothesisForTask(context.Background(), t.taskID, reopenTarget.ID, it.NewEvidence, it.ReopenReason); rerr != nil {
			return id, false, fmt.Errorf("intent created but reopening hypothesis #%d failed: %w", reopenTarget.ID, rerr)
		}
	}
	return id, false, nil
}

func (t *ToolSet) addIntent() actool.CoreTool {
	return t.writeExpTool("add_intent", "Generate an [exploration direction] and write it to the frontier, linking it into the exploration chain. An intent is an open exploration direction, not a fixed type - use summary to freely describe in one sentence what to explore/verify/exploit.\n"+
		"★Prefer batches: put the multiple new directions you screened out this round into the intents array and submit them at once (fewer round trips than calling one by one). Returns an ids array the same length and order as intents (failed items have id=0, details in errors). For a single one, omit intents and give the top-level summary directly.\n"+
		"★The frontier is ordered by [expected value] = expected payout x likelihood / cost, not by submission order. Give vuln_class (and expected_payout_usd when you know the program's bounty table) on every intent so the cheap high-payout direction is claimed first; priority is only the tie-breaker between equal scores.",
		obj(map[string]any{
			"intents":                    map[string]any{"type": "array", "description": "[Prefer this] Array of exploration directions to add, processed in order. Each element has the same fields as the top-level fields below (summary/detail/asset_ids/parent_ids/priority/vuln_class/expected_payout_usd/likelihood/cost_units/grounded/role); a top-level role is inherited by batch items that omit it. The returned ids have the same length and order as this array.", "items": map[string]any{"type": "object"}},
			"vuln_class":                 str("★Which vulnerability class this direction hunts (idor, ssrf, xss, sqli, auth-bypass, open-redirect, info-disclosure, csrf, path-traversal, race-condition, business-logic, subdomain-takeover, jwt-weakness, graphql). The frontier is ordered by expected value = payout x likelihood / cost, and the class supplies the payout and likelihood priors. Naming the class is what makes the direction comparable with the others."),
			"expected_payout_usd":        map[string]any{"type": "number", "description": "Optional: the payout a hit would earn. Supply it when the program's bounty table is known (highest matching row); otherwise the class prior is used."},
			"likelihood":                 map[string]any{"type": "number", "description": "Optional 0..1: your own estimate that this direction yields a valid report (raise it for an authenticated surface or a hunch backed by a fact; keep it honest)."},
			"cost_units":                 map[string]any{"type": "number", "description": "Optional relative effort: 1 = one probe round, 2 = a multi-step chain, 0.5 = a single cheap request. Higher cost lowers the score."},
			"grounded":                   map[string]any{"type": "boolean", "description": "Set true when the direction is anchored on a confirmed fact/finding (not a guess from the goal): grounded directions get a modest likelihood boost."},
			"experiment":                 map[string]any{"type": "object", "description": "REQUIRED on the planner path: structured experiment metadata. {expected_outcome, value_estimate_usd (>=0), uncertainty_rationale, falsifiers:[non-empty...], negative_control (the same request without the suspect input/parameter, or a correctly authorized owner baseline; REQUIRED for low-yield classes), competing_hypothesis_ids:[...], uncertainty (0..1, optional), cost_estimate_usd (>=0, optional), budget:{max_intents?,max_cost_usd?} (max_intents caps non-deleted intents sharing the experiment question_key within this task; max_cost_usd bounds this intent's cost estimate when a task/experiment cost cap is configured; max_tool_calls is not enforced and positive values are refused — omit it or set 0), question_key?}. Missing fields are refused before any write; legacy non-planner calls without it are accepted and flagged legacy_unstructured (EV-only, VOI=0).", "properties": map[string]any{"expected_outcome": str("what observable outcome the experiment expects"), "value_estimate_usd": map[string]any{"type": "number"}, "uncertainty_rationale": str("why the value/outcome is uncertain"), "falsifiers": map[string]any{"type": "array", "items": map[string]any{"type": "string"}}, "negative_control": str("control observation: same request without the suspect input/parameter, or a correctly authorized owner baseline"), "competing_hypothesis_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "uncertainty": map[string]any{"type": "number"}, "cost_estimate_usd": map[string]any{"type": "number"}, "budget": map[string]any{"type": "object"}, "question_key": str("optional grouping key for competing hypotheses")}},
			"goal_id":                    map[string]any{"type": "integer", "description": "Optional goal node id whose budget_max_intents acts as a tighter intent cap."},
			"summary":                    str("[single] One sentence describing this exploration direction: what to do + why. Make the direction clear; it does not depend on asset ids. 3-layer contract: the summary is a single-line gist of at most 280 runes — anything longer goes in detail."),
			"detail":                     str("Optional full detail for this direction (longer rationale, exact coordinates, replay notes). Stored on the intent payload and fetched via node_detail; never rendered in overviews. The summary must stay within its 280-rune single-line gist."),
			"asset_ids":                  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "The [target asset ids] this direction will test/attack (**prefer to pass them**; 0/1/several; these are asset ids returned by list_assets, not exploration node ids): which assets (site/endpoint/parameter/host etc.) this direction targets. Whenever the direction revolves around specific assets, do pass them - it is the structured marker of \"which targets this exploration hits\", used for coverage dedup and for linking the intent into the asset chain. Leave it empty only for pure global reconnaissance where there really is no specific target asset."},
			"parent_ids":                 map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "Upstream anchor ids (optional; 0/1/several): which [confirmed facts/findings] this direction was synthesized from. **Only existing fact/finding node ids; not intents/goals/hints** - an intent must anchor on confirmed knowledge, discovery-driven rather than invented. Pass several when several facts jointly produce one new intent; for a brand-new top-level recon direction leave it empty (it is attached to the task's origin fact automatically)."},
			"priority":                   intp("Priority 0-10, default 5"),
			"escalation_finding_id":      map[string]any{"type": "integer", "description": "escalation intent only: standalone finding id from escalation_candidates"},
			"follow_up_finding_id":       map[string]any{"type": "integer", "description": "optional: standalone finding id from graph_overview.triage_feedback when this intent acts on that feedback (the suggested next test); marks the feedback disposition=acted"},
			"escalation_hypothesis":      str("escalation intent only: the concrete chain hypothesis to prove"),
			"expected_impact":            str("escalation intent only: expected impact after the chain, e.g. account takeover / mass data / RCE"),
			"tier":                       map[string]any{"type": "string", "enum": []string{"scout", "standard", "chain_lead", "alt_vendor", "candidate_prereq"}, "description": "optional execution tier: scout (4m fast read-only host/foothold profiling), standard (default), chain_lead (60–90m extended context + sub-probe offload for multi-stage chains; default for escalation_finding_id, continuation_checkpoint_id, follow_up_finding_id and kind=exploit intents), alt_vendor (alternate model family for doubtful-negative re-checks), candidate_prereq (focused prerequisite-first hunt for a needs_evidence finding)"},
			"continuation_checkpoint_id": map[string]any{"type": "integer", "description": "optional node id of a prior ChainCheckpoint fact so a continuation worker resumes directly at the next hop"},
			"hypothesis_id":              idp("optional: the hypotheses.id (from upsert_hypothesis/propose_hypothesis) this direction is a variant of. A direction whose hypothesis is CLOSED (refuted/blocked) is refused unless both new_evidence and reopen_reason are given (which reopens it)."),
			"route_id":                   intp("optional canonical_routes.id this intent exercises; combined with vuln_class it ties the intent to the hypothesis guard and the tested-classes backlog."),
			"input_id":                   intp("optional canonical_inputs.id this intent exercises; same guard/backlog linkage as route_id."),
			"new_evidence":               str("optional: new fact/finding summary that invalidates a closed hypothesis' close_reason"),
			"reopen_reason":              str("optional: why the closed hypothesis' close_reason no longer holds"),
			"model_ref":                  str("optional but expected: the threat-model row key (threat_model / record_threat_model) this direction tests, e.g. \"flow:password_reset\" or \"trigger:cross_tenant_read\". model_gaps in graph_overview lists rows no intent has cited yet."),
			"kind":                       map[string]any{"type": "string", "enum": []string{"recon", "matrix", "browser", "exploit", "followup"}, "description": "optional: what kind of work this direction is. Enumeration (recon/matrix) should stay a small share of the round; browser is the bounded real-browser exploration lane (walk unauth + authenticated, read the returned routes/endpoints/js_files/forms, import the session into http_session); exploit/followup directions test a modelled flow or trigger."},
			"role":                       map[string]any{"type": "string", "enum": []string{"surface-mapping", "threat-modeling", "code-audit", "dynamic-testing", "candidate-verification"}, "description": "optional worker role preset: injects that role's code-owned contract (mandatory handoff + coverage notes); use surface-mapping for route/entry mapping, threat-modeling for DFD/STRIDE, code-audit for source, dynamic-testing for live tests, candidate-verification for independent reproduction"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Intents    []intentItem `json:"intents"`
				intentItem              // single mode: top-level summary/asset_ids/parent_ids/priority
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Intents) > 0
			items := a.Intents
			if !batch {
				items = []intentItem{a.intentItem}
			} else if strings.TrimSpace(a.Role) != "" {
				for i := range items {
					if strings.TrimSpace(items[i].Role) == "" {
						items[i].Role = a.Role
					}
				}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			alreadyActive := map[string]int64{}
			createdAny := false
			for i, it := range items {
				id, dedup, err := t.addOneIntent(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				if dedup {
					// idempotent retry of an already-created intent: not a new dispatch
					alreadyActive[strconv.Itoa(i)] = id
					continue
				}
				createdAny = true
				t.intentsCreated++
			}

			// The human dispatched an intent directly through the main agent → if the task is already done (the goalless branch with no open goals),
			// pull it back to running so a worker can claim and execute this intent. resumeTask is wired only by the main agent's Chat
			// (SetResumeTask); the planner's ToolSet has it nil, so this block is a no-op when the planner calls add_intent itself
			// and does not affect its normal intent production. The intent node was already created above (open), so reviving cannot misjudge and drain it.
			if createdAny && t.resumeTask != nil {
				t.resumeTask()
			}

			if !batch { // single: keep the original return
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				if _, ok := alreadyActive["0"]; ok {
					return actool.Text(fmt.Sprintf("intent already active: %d", ids[0])), nil
				}
				return actool.Text(fmt.Sprintf("intent created: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(alreadyActive) > 0 {
				out["already_active"] = alreadyActive
			}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) listGoals() actool.CoreTool {
	return t.readExpTool("list_goals", "List this task's goal nodes and their states (open/met), for judging whether the goal is achieved.",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			g, _ := t.ts.ListByKind(db.KindGoal, 100)
			return jsonResult(g)
		})
}

// Completion-gate data-source helpers (AG-3). Each returns an error when
// its source is unavailable or fails, so callers fail closed: previously
// every lookup error was swallowed into zero/nil and the gate resolved to
// "complete" on a database outage.
func (t *ToolSet) countOpenIntents() (int, error) {
	if t.countOpenIntentsFn != nil {
		return t.countOpenIntentsFn()
	}
	if t.ts == nil {
		return 0, fmt.Errorf("no exploration store")
	}
	return t.ts.CountOpenIntents()
}

func (t *ToolSet) countRunningIntents() (int, error) {
	if t.countRunningIntentsFn != nil {
		return t.countRunningIntentsFn()
	}
	if t.ts == nil {
		return 0, fmt.Errorf("no exploration store")
	}
	return t.ts.CountRunningIntents()
}

func (t *ToolSet) taskCoverage() (*db.Coverage, error) {
	if t.taskCoverageFn != nil {
		return t.taskCoverageFn()
	}
	if t.as == nil || t.taskID <= 0 {
		return nil, fmt.Errorf("no asset store or task context for coverage")
	}
	return t.as.TaskCoverageWithSources(t.taskID)
}

func (t *ToolSet) stuckHighFindings() ([]db.StuckFinding, error) {
	if t.stuckHighFn != nil {
		return t.stuckHighFn()
	}
	if t.ts == nil {
		return nil, fmt.Errorf("no exploration store")
	}
	fh, err := t.ts.FindingHealthDigest()
	if err != nil {
		return nil, err
	}
	// Only quarantined high/critical findings block completion. needs_evidence
	// means the triager could not prove it yet — the finding is recorded and
	// visible, and blocking on it turned every triage backlog into a deadlock.
	stuck := make([]db.StuckFinding, 0, len(fh.StuckHigh))
	for _, sf := range fh.StuckHigh {
		if sf.Status == db.FindingQuarantined {
			stuck = append(stuck, sf)
		}
	}
	return stuck, nil
}

func (t *ToolSet) listGoalNodes() ([]*db.Node, error) {
	if t.listGoalsFn != nil {
		return t.listGoalsFn()
	}
	if t.ts == nil {
		return nil, fmt.Errorf("no exploration store")
	}
	return t.ts.ListByKind(db.KindGoal, 1000)
}

// completionBlock performs the exhaustive-hunt check at a completion point:
// untested in-scope assets (when coverage is enabled) and quarantined
// high/critical findings. Open/running intents do not block — terminal
// settlement stops leftover work; the counts are still read so a broken data
// source fails closed. It returns "" when the task may complete. AG-3: any
// lookup error (or missing data source) is a block reason — completion cannot
// be verified, so it does not happen.
func (t *ToolSet) completionBlock() string {
	var problems []string
	open, err := t.countOpenIntents()
	if err != nil {
		problems = append(problems, fmt.Sprintf("open-intent count: %v", err))
	}
	running, err := t.countRunningIntents()
	if err != nil {
		problems = append(problems, fmt.Sprintf("running-intent count: %v", err))
	}
	var cov *db.Coverage
	if !t.coverageDisabled {
		c, cerr := t.taskCoverage()
		if cerr != nil {
			problems = append(problems, fmt.Sprintf("coverage: %v", cerr))
		} else {
			cov = c
		}
	}
	// Evidence-quality leg: high/critical findings parked in
	// quarantined/needs-evidence block completion even on coverage-off
	// tasks (FindingHealthDigest counts them per exploration).
	stuckHigh, err := t.stuckHighFindings()
	if err != nil {
		problems = append(problems, fmt.Sprintf("stuck-finding health: %v", err))
	}
	if len(problems) > 0 {
		return fmt.Sprintf("cannot verify completion: %s; finish or retry after the lookup recovers instead of ending the task now", strings.Join(problems, "; "))
	}
	if msg := completionBlockReasonFull(open, running, cov, t.coverageDisabled, stuckHigh); msg != "" {
		return msg
	}
	if fmsg, ferr := t.coverageFrontierBlocker(); ferr != nil {
		return fmt.Sprintf("cannot verify proof-gated coverage frontier: %v; retry after the lookup recovers instead of ending the task now", ferr)
	} else if fmsg != "" {
		return fmsg
	}
	if bmsg, berr := t.frontierBlindSpotBlocker(); berr != nil {
		return fmt.Sprintf("cannot verify route/auth blind spots: %v; retry after the lookup recovers instead of ending the task now", berr)
	} else if bmsg != "" {
		return bmsg
	}
	return ""
}

func (t *ToolSet) proveGoal() actool.CoreTool {
	return t.writeExpTool("prove_goal", "Call this when you judge that a finding/fact proves a goal achieved. An open-ended hunt goal (e.g. \"Find as many exploitable security issues as possible.\") is never proven by one finding: keep hunting and use exhausted=true only after all open/running intents have drained and in-scope coverage is complete. Also use exhausted=true when a class goal has been exhaustively tested across the full scope with no vulnerability found: link the evidence node to the goal node and mark the goal met.",
		obj(map[string]any{
			"goal_id":     idp("goal node id"),
			"evidence_id": idp("id of the finding/fact node that proves it"),
			"reason":      str("why this evidence satisfies the goal"),
			"exhausted":   map[string]any{"type": "boolean", "description": "Optional: set true to close an exhausted goal — a class-specific goal with a negative-summary fact, or an open-ended hunt goal — only after all open/running intents have finished and in-scope coverage is complete."},
		}, "goal_id", "evidence_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				GoalID     json.RawMessage `json:"goal_id"`
				EvidenceID json.RawMessage `json:"evidence_id"`
				Reason     string          `json:"reason"`
				Exhausted  bool            `json:"exhausted"`
			}
			_ = json.Unmarshal(in, &a)
			goal, ev := pid(a.GoalID), pid(a.EvidenceID)
			if goal == 0 || ev == 0 {
				return actool.Errorf("goal_id and evidence_id are required"), nil
			}
			goalNode, err := t.ts.GetNode(goal)
			if err != nil || goalNode == nil || goalNode.Kind != db.KindGoal {
				return actool.Errorf("goal_id must be a goal node of this task (linked-task goals are read-only)"), nil
			}
			evidenceNode, err := t.ts.GetNodeWithSources(ev)
			if err != nil || evidenceNode == nil || (evidenceNode.Kind != db.KindFact && evidenceNode.Kind != db.KindFinding) {
				return actool.Errorf("evidence_id must be a fact/vulnerability node of this task or a directly linked task"), nil
			}
			// A capability proves a goal only when something backstops it: an unproven
			// (or closed) capability is a claim, and completion ends all hunting.
			cp, isCap := isCapabilityNode(evidenceNode)
			if isCap && !cp.Verified {
				why := "it has no proving finding/fact or traffic reference"
				if cp.Status == "closed" {
					why = "it was closed as unreachable (" + cp.CloseReason + ")"
				}
				return actool.Errorf(fmt.Sprintf("goal not proven: capability #%d (%s %s %s) is not verified: %s. Attach proving_ids (a confirmed finding/fact node id) or traffic_refs, then prove again.", ev, cp.Holder, cp.Verb, cp.Object, why)), nil
			}
			// P1-15 verbatim provenance (ARTEX prove_goal): a fact whose source
			// is the target's own response never proves a goal, and a fact that
			// claims recorded provenance must be observed, correctly paired,
			// and backed by a recorded activity of THIS exploration whose tool
			// result holds every evidence line verbatim (or, for operator_input,
			// a human turn whose quote contains the summary). Lookup errors
			// fail closed. Legacy facts with no provenance field keep the
			// Obsidra gates below unchanged. A verified capability is already
			// backstopped by its proving ids/traffic, so it skips this gate
			// exactly as in ARTEX.
			if evidenceNode.Kind == db.KindFact && !isCap {
				fp := parseFactProofFields(evidenceNode.Payload)
				needsActivity, issue := factProvenancePhase1(fp)
				if issue != "" {
					return actool.Errorf("goal not proven: " + issue + "; the goal stays open"), nil
				}
				if needsActivity {
					actKind, actDetail, found, ferr := t.provenanceActivity(fp.ActivityID)
					if ferr != nil {
						return actool.Errorf(fmt.Sprintf("goal not proven (fail-closed): fact %d activity verification unavailable (%v); the goal stays open", ev, ferr)), nil
					}
					if !found {
						return actool.Errorf(fmt.Sprintf("goal not proven (fail-closed): fact %d is not backed by a matching recorded activity in this task; the goal stays open", ev)), nil
					}
					if aissue := factProvenanceActivityIssue(fp, actKind, actDetail); aissue != "" {
						return actool.Errorf("goal not proven: " + aissue + "; the goal stays open"), nil
					}
				}
			}
			// Gate the proof before recording it. Completion ends all hunting, so the
			// evidence has to hold up: a class goal needs a finding rather than a fact, a
			// triaged-out finding cannot prove anything, and a declared coverage quota
			// must actually be met. The gate returns a message the model can act on.
			var reqs goalProofRequirements
			if len(goalNode.Payload) > 0 {
				_ = json.Unmarshal(goalNode.Payload, &reqs)
			}
			findingStatus := ""
			findingSeverity := ""
			findingVulnClass := ""
			if evidenceNode.Kind == db.KindFinding {
				st, found, serr := t.ts.FindingStatusForNode(ev)
				if serr != nil {
					// Fail closed (P1-15): an unverifiable triage status must
					// not read as deliverable.
					return actool.Errorf(fmt.Sprintf("goal not proven (fail-closed): cannot verify the finding's status (%v); leave the goal open and retry once the lookup recovers", serr)), nil
				}
				if found {
					findingStatus = st
				}
				var ep struct {
					Severity  string `json:"severity"`
					VulnClass string `json:"vulnclass"`
				}
				if len(evidenceNode.Payload) > 0 {
					_ = json.Unmarshal(evidenceNode.Payload, &ep)
					findingSeverity = ep.Severity
					findingVulnClass = ep.VulnClass
				}
			}
			// AG-3: a quota/exhaustion proof needs its coverage and intent
			// counts verified — a lookup error blocks instead of silently
			// reading as "no coverage needed / nothing active".
			var cov *db.Coverage
			if reqs.CoverageMinPct > 0 || a.Exhausted {
				c, cerr := t.taskCoverage()
				if cerr != nil {
					return actool.Errorf(fmt.Sprintf("goal not proven: cannot verify coverage for this goal's quota/exhaustion proof (%v); leave the goal open and retry once the lookup recovers", cerr)), nil
				}
				cov = c
			}
			activeIntents := 0
			if a.Exhausted {
				n, err := t.countOpenIntents()
				if err != nil {
					return actool.Errorf(fmt.Sprintf("goal not proven: cannot verify open intents before closing a goal as exhausted (%v); leave the goal open and retry once the lookup recovers", err)), nil
				}
				activeIntents += n
				n, err = t.countRunningIntents()
				if err != nil {
					return actool.Errorf(fmt.Sprintf("goal not proven: cannot verify running intents before closing a goal as exhausted (%v); leave the goal open and retry once the lookup recovers", err)), nil
				}
				activeIntents += n
			}
			// An open-ended hunt goal ("find as many ... as possible") is never
			// achieved by one finding/fact: it may close only as exhausted after
			// the frontier drains and in-scope coverage is complete. Checking it
			// here (not only at task completion) also protects a multi-goal task
			// from marking the hunt goal met while related work is still running.
			if issue := openHuntProofIssueForMode(reqs.Text, reqs.SuccessCriteria, reqs.GoalMode, cov, t.coverageDisabled, a.Exhausted, activeIntents); issue != "" {
				return actool.Errorf("goal not proven: " + issue), nil
			}
			// Exhaustion is an area/negative proof, never proof of a finite
			// deliverable. A finite goal closes only on positive evidence matching
			// its success criteria; otherwise it stays open and the task reports
			// incomplete at deadline.
			if a.Exhausted {
				mode := NormalizeGoalMode(reqs.GoalMode)
				if mode == "" {
					mode = InferGoalMode(reqs.Text, reqs.SuccessCriteria)
				}
				if mode == GoalModeFinite {
					return actool.Errorf("goal not proven: a finite goal cannot be closed by exhaustion — prove its success criteria with positive evidence, or leave it open and report incomplete_at_deadline"), nil
				}
			}
			// An achievement goal (no vulnclass) is closed by a positive evidence fact, so
			// the fact has to be POSITIVE: a fact saying the target stopped, the
			// budget ran out, or the goal is unreachable must never close it. The goal stays
			// open and the operator can restart the target and resume the task.
			// exhausted=true on an area goal is the planner declaring the area
			// tested with nothing found (mirroring the class-goal exhausted path): the
			// negative summary IS the declaration, so the blocked-marker scan must not
			// reject it.
			if reqs.VulnClass == "" && evidenceNode.Kind == db.KindFact && proofDeclaresBlocked(a.Reason, evidenceNode.Payload) && !a.Exhausted {
				return actool.Errorf("goal not proven: the reason or evidence says the goal is blocked, unreachable, or the target stopped — that proves nothing. Leave the goal open; when the target is back, resume and collect the actual evidence"), nil
			}
			// A target reset invalidates every pre-reset observation: an exhausted proof
			// built on a sweep from the previous epoch describes state that no longer
			// exists. Refuse it and force the surface to be re-tested in the new epoch.
			if a.Exhausted {
				if epochID, _, epochNo := latestTargetEpoch(t.ts); epochID > 0 && ev < epochID {
					return actool.Errorf(fmt.Sprintf("goal not proven: this exhausted proof relies on evidence older than target epoch %.0f (node %d). The target reset after that evidence was recorded, so its state was wiped; re-test the surface in the current epoch before closing the goal", epochNo, epochID)), nil
				}
			}
			if issue := proofGateVerdictWithExhaustion(reqs.VulnClass, evidenceNode.Kind, findingStatus, cov, reqs.CoverageMinPct, a.Exhausted, activeIntents); issue != "" {
				return actool.Errorf("goal not proven: " + issue), nil
			}
			if evidenceNode.Kind == db.KindFinding {
				if sevIssue := checkFindingMeetsGoalBar(reqs.Text, reqs.SuccessCriteria, reqs.MinSeverity, reqs.VulnClass, findingSeverity, findingVulnClass); sevIssue != "" {
					return actool.Errorf("goal not proven: " + sevIssue), nil
				}
			}
			// P1-15 bound-traffic host match (ARTEX VerifyFindingProofForNode):
			// a finding WITH bound traffic closes a goal only when at least one
			// bound snapshot is verified against the live capture store AND its
			// host matches the finding's linked assets — recomputed from the
			// current bindings, so a later bind_finding_traffic counts. Lookup
			// errors fail closed. Findings without any bound traffic (including
			// node-only findings with no finding record) keep Obsidra's gates
			// above: non-HTTP findings legitimately have no packets.
			if evidenceNode.Kind == db.KindFinding {
				snaps, hosts, roots, hasBindings, lerr := t.loadBoundTrafficProof(ctx, ev)
				if lerr != nil {
					return actool.Errorf(fmt.Sprintf("goal not proven (fail-closed): finding %d proof verification unavailable (%v); the goal stays open", ev, lerr)), nil
				}
				if hasBindings {
					if issue := findingBoundTrafficIssue(snaps, hosts, roots, t.trafficExistsChecker(ctx)); issue != "" {
						return actool.Errorf(fmt.Sprintf("goal not proven: finding %d cannot close goal %d (%s). The finding remains recorded and visible; bind at least one verified traffic_ref matching the finding's asset via bind_finding_traffic, or prove the goal with an observed fact. The goal stays open.", ev, goal, issue)), nil
					}
				}
			}
			// Completion gate: refuse the proof if it would mark the LAST goal while real
			// hunting work remains (untested in-scope assets, or a quarantined
			// high/critical finding). A bug-bounty task does not end on the planner's
			// say-so while the scope is untested. Open/running intents no longer block:
			// terminal settlement stops leftover work (see completionBlockReasonFull).
			// AG-3: if the goal list itself cannot be read, the last-goal
			// determination is unverifiable — block rather than skip the
			// completion gate entirely.
			goals, gerr := t.listGoalNodes()
			if gerr != nil {
				return actool.Errorf(fmt.Sprintf("goal not proven: cannot list this task's goals to check whether this is the last one (%v); leave the goal open and retry once the lookup recovers", gerr)), nil
			}
			{
				lastUnmet := true
				for _, g := range goals {
					if g.ID == goal {
						continue
					}
					if g.State != "met" {
						lastUnmet = false
						break
					}
				}
				if lastUnmet {
					if block := t.completionBlock(); block != "" {
						return actool.Errorf("goal not proven: " + block), nil
					}
				}
			}
			// Commit the proof before claiming completion: a goal that cannot be
			// recorded is not marked met, so "done" always has an auditable claim
			// behind it. The write is detached from the run clock: the settlement
			// planner round runs with the task's already-expired deadline on ctx, and a
			// valid proof must still land (historical runs lost final proofs to
			// "context deadline exceeded").
			actor := t.worker
			if actor == "" {
				actor = "agent"
			}
			writeCtx, writeCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer writeCancel()
			proof, proofErr := t.ts.RecordGoalProof(writeCtx, goal, ev, a.Reason, actor)
			if proofErr != nil {
				return actool.Errorf(fmt.Sprintf("cannot record the proof, the goal is not marked met: %v", proofErr)), nil
			}
			_ = t.ts.Link(ev, db.RelProves, goal)
			_ = t.ts.SetNodeState(goal, "met")
			// Each time a goal is marked met, check whether [all goals] of this task are met; if so, the task is judged
			// complete automatically (GoalMet set) with no reliance on the model explicitly calling goal_met.
			if goals, err := t.ts.ListByKind(db.KindGoal, 1000); err == nil && len(goals) > 0 {
				allMet := true
				for _, g := range goals {
					if g.State != "met" {
						allMet = false
						break
					}
				}
				if allMet {
					t.GoalMet = true
					t.Reason = fmt.Sprintf("all %d goals are met (triggered last by goal %d)", len(goals), goal)
					return actool.Text(fmt.Sprintf("goal %d marked met (proof #%d); all goals of this task are achieved, the task is judged complete automatically", goal, proof.ID)), nil
				}
			}
			return actool.Text(fmt.Sprintf("goal %d marked met (proof #%d)", goal, proof.ID)), nil
		})
}

func (t *ToolSet) goalMet() actool.CoreTool {
	return writeTool("goal_met", "[End the whole task now] - call only when you are sure [every goal of the task is truly achieved and the whole thing is wrapped up] (note this is the task as a [whole]; achieving just one of its goals/one finding/one vulnerability [does not count] - in that case just mark that goal with prove_goal). ⚠️It is not for \"ending this planning round\": whether this round has no new intent to dispatch or is waiting on worker output, [just end the round, do not call this tool] (0 intents is perfectly normal). Normal judgment should prefer proving goals one by one with prove_goal: goal_met verifies every goal is already proven met (via prove_goal) and no completion blockers remain, and refuses otherwise — it cannot skip per-goal proof.",
		obj(map[string]any{"reason": str("reason for completion (must be evidence that the goal is truly achieved, not a round-ending reason like \"no new direction this round\")")}, "reason"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Reason string }
			_ = json.Unmarshal(in, &a)
			// AG-3: goal_met gets the same fail-closed checks as prove_goal's
			// last-goal path. It is default-unbound (not bound to any agent by
			// default), but once bound manually it must not bypass per-goal
			// proof: every goal must already be met, and the completion gate
			// (which now blocks on any lookup error) must be clear. A task
			// with no goals at all is governed by the completion gate alone.
			goals, err := t.listGoalNodes()
			if err != nil {
				return actool.Errorf(fmt.Sprintf("task not complete: cannot verify this task's goals (%v); leave the task running and retry once the lookup recovers", err)), nil
			}
			for _, g := range goals {
				if g.State != "met" {
					return actool.Errorf(fmt.Sprintf("task not complete: goal #%d is not marked met; prove each goal with prove_goal (evidence-backed) first — goal_met does not skip per-goal proof", g.ID)), nil
				}
			}
			if block := t.completionBlock(); block != "" {
				return actool.Errorf("task not complete: " + block), nil
			}
			t.GoalMet = true
			t.Reason = a.Reason
			return actool.Text("acknowledged: goal marked met"), nil
		})
}

// --- worker write tools ---

func (t *ToolSet) addFinding() actool.CoreTool {
	return writeTool("report_finding", "Record a confirmed vulnerability, using evidence to supply verifiable evidence such as command output and logs. In task context pass the current intent_id. The returned finding_id is the standalone finding record ID and finding_node_id is the exploration node ID (the first line keeps that node number).", obj(map[string]any{
		"vulnclass": str("vulnerability class"), "vuln_class": str("alias for vulnclass"), "name": str("short finding TITLE: vulnerability class + affected endpoint/parameter, at most 96 characters. Put impact, escalation, PoC and evidence in summary/impact/evidence - a longer name is shortened by the recorder"), "severity": str("critical|high|medium|low"), "summary": str("finding summary"),
		"intent_id": idp("intent id of the current task"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "affected asset ids"},
		"evidence":         str("evidence/PoC text"),
		"description":      str("Root cause in deliverable prose: what the feature does and why the flaw exists. No tool names, no narration of how you found it"),
		"impact":           str("Verified impact in deliverable prose: what an attacker gains, quantified (whose data, how many records, which privilege). Must be demonstrated, not theoretical"),
		"remediation":      str("Actionable fix at parameter or code level, one or two concrete steps"),
		"conditions":       str("Structured claim: target epoch/revision, accounts/roles/principals, and configuration/conditions under which the effect was observed"),
		"controls":         str("Structured claim: baseline/negative-control evidence (e.g. owner baseline traffic id and refused control) and how it differs from the proof"),
		"observed":         str("Structured claim: the raw observation/effect actually seen, separated from inference"),
		"inference":        str("Structured claim: the security conclusion drawn from the observation (what is broken and why)"),
		"unknowns":         str("Structured claim: what the proof does NOT establish, untested conditions/variants, and open questions"),
		"new_information":  str("Required when the same vulnerability class/location was previously dismissed: state what is genuinely new that answers the dismissal reason; otherwise report_finding returns previously_dismissed without registering."),
		"evidence_hint_id": idp("Optional: the ID of the hint node in this task that corresponds to this vulnerability; its structured traffic_refs are carried automatically. Cannot reference an inherited hint or another vulnerability's hint"),
		"force_new":        map[string]any{"type": "boolean", "description": "Optional: set true to register this finding even if it fingerprint-matches an existing finding (distinct bug on the same endpoint/class that dedup would wrongly suppress). Default false: exact class+method+endpoint duplicates are not re-registered."},
		"traffic_refs": map[string]any{"type": "array", "description": "Optional; for HTTP/HTTPS vulnerabilities, first search and verify one by one that the request/response really supports the conclusion, then fill in the real IDs in reproduction order. For non-HTTP vulnerabilities such as TCP, or when nothing was captured or no exact record is found, omit it or pass [] - reporting is not blocked; you may explain why in evidence and supply other verifiable evidence. Do not guess IDs, do not infer a link from host name/timestamp, and do not re-probe merely to fill in traffic. Roles: baseline normal control / proof vulnerability demonstration / verification supplementary verification / supporting auxiliary evidence. Each item needs traffic_id or its flow_id alias.",
			"items": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"traffic_id": str("real traffic/exchange ID returned by traffic_search"),
					"flow_id":    str("alias for traffic_id (captured flow/exchange id)"),
					"role":       map[string]any{"type": "string", "enum": []string{"baseline", "proof", "verification", "supporting"}},
					"note":       str("how this traffic supports the vulnerability conclusion"),
				},
				"anyOf": []any{
					map[string]any{"required": []string{"traffic_id"}},
					map[string]any{"required": []string{"flow_id"}},
				},
			}},
	}, "severity", "summary", "description", "impact", "remediation", "conditions", "controls", "observed", "inference", "unknowns"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var a struct {
			VulnClass      string            `json:"vulnclass"`
			VulnClassAlias string            `json:"vuln_class"`
			Name           string            `json:"name"`
			Severity       string            `json:"severity"`
			Summary        string            `json:"summary"`
			Evidence       string            `json:"evidence"`
			Description    string            `json:"description"`
			Impact         string            `json:"impact"`
			Remediation    string            `json:"remediation"`
			Conditions     string            `json:"conditions"`
			Controls       string            `json:"controls"`
			Observed       string            `json:"observed"`
			Inference      string            `json:"inference"`
			Unknowns       string            `json:"unknowns"`
			NewInformation string            `json:"new_information"`
			IntentID       json.RawMessage   `json:"intent_id"`
			AssetIDs       []json.RawMessage `json:"asset_ids"`
			TrafficRefs    []db.TrafficRef   `json:"traffic_refs"`
			EvidenceHintID json.RawMessage   `json:"evidence_hint_id"`
			ForceNew       bool              `json:"force_new"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if strings.TrimSpace(a.VulnClass) == "" && strings.TrimSpace(a.VulnClassAlias) != "" {
			a.VulnClass = strings.TrimSpace(a.VulnClassAlias)
		}
		if strings.TrimSpace(a.VulnClass) == "" {
			return actool.Errorf("missing required property \"vulnclass\" (or \"vuln_class\")"), nil
		}
		missingClaim := []string{}
		for _, f := range []struct {
			name, value string
		}{
			{"conditions", a.Conditions}, {"controls", a.Controls}, {"observed", a.Observed},
			{"inference", a.Inference}, {"unknowns", a.Unknowns},
		} {
			if strings.TrimSpace(f.value) == "" {
				missingClaim = append(missingClaim, f.name)
			}
		}
		if len(missingClaim) > 0 {
			return actool.Errorf("report_finding requires structured claim fields: " + strings.Join(missingClaim, ", ") + " (conditions, controls, observed, inference, unknowns — separate what was observed from what is inferred and what remains unknown)"), nil
		}
		if t.ts == nil {
			return actool.Errorf("report_finding needs task context; in a platform conversation, hand the vulnerability off to the matching task through add_task_hint, carrying the existing traffic_refs in the hint, and let the task Agent register it. An already registered vulnerability can be bound later with bind_finding_traffic."), nil
		}
		hintID := pid(a.EvidenceHintID)
		if len(a.EvidenceHintID) > 0 && hintID <= 0 {
			return actool.Errorf(fmt.Sprintf("evidence_hint_id must be a positive hint NODE id (the numeric id returned by add_hint's ids array or single 'hint added: N' response), got %s; omit it when there is no handoff hint", strings.TrimSpace(string(a.EvidenceHintID)))), nil
		}
		// Auto-binding off: traffic_refs are ignored instead of rejecting the call
		// (stripTrafficParameters already removes both params from the advertised
		// schema, but models routinely emit stray fields). The cited hint node is
		// still validated and persisted as evidence_hint_node_id so read-only
		// reconciliation can later restore the hint's structured traffic_refs for
		// the report projection; the referenced traffic stays unbound here.
		bindingEnabled := findingTrafficBindingEnabled()
		if !bindingEnabled {
			a.TrafficRefs = nil
		}
		refs, err := t.findingRefsFromHint(hintID, a.TrafficRefs)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if !bindingEnabled {
			refs = nil
		}
		// The cited exchanges are read before anything is recorded
		// (agent/impact_oracle.go): refuse only when every proof contradicts
		// the claimed class, and otherwise keep the doubt on record.
		impact := t.checkFindingImpact(ctx, db.RecordFindingInput{VulnClass: a.VulnClass, Name: a.Name}, refs)
		if impact.refuse != "" {
			return actool.Errorf(impactPrefix + impact.refuse + " The finding was NOT registered." + impactAdvice), nil
		}
		// Capture-off HTTP downgrade (AG-15): with capture disabled no HTTP
		// proof can ever be recorded or verified, so an unbound HTTP finding
		// files as needs_evidence (a candidate), never as confirmed. The
		// capture-off prompt guidance alone did not enforce this.
		captureDowngrade := !t.captureEnabled() && len(refs) == 0 && !nonHTTPFindingClass(a.VulnClass)
		const captureOffNote = "capture is off, so this HTTP finding has no recorded traffic to verify its proof; recorded as needs_evidence (candidate) instead of confirmed. Re-run the decisive request with capture enabled and bind the traffic, or record file/command-output proof via record_artifact_receipt."
		// The acceptance standard runs before the write, not after: a class no platform
		// pays for is quarantined at filing time (kept, releasable, never in the report),
		// and an upgradeable class carries its upgrade condition in the tool result so the
		// caller can strengthen the finding now instead of learning it from triage.
		// AG-14: blocked classes judge the finding's own class+name only.
		// Evidence is not fed to the blocker (it routinely quotes
		// rate-limit/CSP vocabulary circumstantially on real findings);
		// the blind-OOB gate below still reads summary+evidence, where
		// blindness markers legitimately live.
		blocked, acceptanceReason := FindingAcceptanceBlocked(a.VulnClass, a.Name, a.Summary)
		acceptanceWarnings := FindingAcceptanceWarnings(a.VulnClass, a.Name, a.Summary)
		// Blind classes are proof-gated, not class-blocked: the same class is reportable
		// the moment the target called back. The gate therefore runs after the class
		// standard and only downgrades a finding that has no recorded callback behind it.
		var gateNote string
		if needsCallback, blindClass := FindingNeedsOOBCallback(a.VulnClass, a.Name, a.Summary+" "+a.Evidence); needsCallback && !blocked {
			switch proven, detail := t.oobProofForBlind(ctx, a.Summary+"\n"+a.Evidence); {
			case t.oob == nil:
				blocked = true
				acceptanceReason = blindClass + " is only provable out of band, and this deployment has no callback service configured, so it cannot be proven here. Record what you sent and what came back as a fact with record_fact, and report the class only if you can show the outcome in band."
				gateNote = acceptanceReason + " The finding was recorded so nothing is lost, but it is quarantined: it is excluded from the report and the push alerts until the operator enables the out-of-band collaborator and releases it."
			case proven:
				if detail != "" {
					acceptanceWarnings = append(acceptanceWarnings, detail)
				}
			default:
				blocked = true
				acceptanceReason = blindClass + " is only provable out of band: no callback was recorded for this task, so nothing shows the target contacted the collaborator. Mint a token with oob_create, embed its url in the payload, confirm the hit with oob_hits, then cite the callback (remote_addr and headers) in the evidence; if nothing ever arrived, record the attempt as a fact with record_fact instead."
				gateNote = acceptanceReason + " The finding was recorded so nothing is lost, but it is quarantined: it is excluded from the report and the push alerts until a callback is recorded and an operator releases it."
			}
		}
		input := db.RecordFindingInput{TaskID: t.taskID, ExplorationID: t.ts.ID(), IntentID: pid(a.IntentID), VulnClass: a.VulnClass, Name: a.Name, Severity: a.Severity, Summary: a.Summary, Evidence: a.Evidence, Worker: t.worker, AssetIDs: pidList(a.AssetIDs),
			Description: a.Description, Impact: a.Impact, Remediation: a.Remediation,
			Conditions: a.Conditions, Controls: a.Controls, Observed: a.Observed, Inference: a.Inference, Unknowns: a.Unknowns,
			NewInformation:     a.NewInformation,
			EvidenceHintNodeID: hintID}
		if impact.doubt != "" {
			input.Unknowns = strings.TrimSpace(a.Unknowns + "\n" + impactPrefix + impact.doubt)
		}
		// Deterministic duplicate suppression runs BEFORE any write: a reworded
		// re-verification of the same class on the same endpoint and parameter is a
		// duplicate, and registering it again buries the canonical finding on the board.
		if !a.ForceNew {
			if match, dup := t.fingerprintDuplicateWithRefs(input, refs); dup {
				dupOut := map[string]any{
					"finding_id":                   0,
					"duplicate_not_registered":     true,
					"dedup_source":                 "fingerprint",
					"duplicate_of_finding_id":      match.FindingID,
					"duplicate_of_finding_node_id": match.NodeID,
					"fingerprint":                  match.Fingerprint,
					"note":                         "An existing finding already covers this exact vulnerability class on this endpoint and parameter. Do not re-register it: strengthen the existing finding (update_finding_report / bind_finding_traffic) or escalate it with update_finding_escalation.",
				}
				if impact.doubt != "" {
					dupOut["impact_check"] = impact.doubt
				}
				return jsonResult(dupOut)
			}
		}
		if !a.ForceNew && strings.TrimSpace(a.NewInformation) == "" {
			if match, status, reason, ok := t.fingerprintDismissedMatchWithRefs(input, refs); ok {
				return jsonResult(map[string]any{
					"finding_id":            0,
					"previously_dismissed":  true,
					"prior_finding_id":      match.FindingID,
					"prior_finding_node_id": match.NodeID,
					"prior_status":          status,
					"prior_reason":          reason,
					"fingerprint":           match.Fingerprint,
					"note":                  "This class/location was previously dismissed. Do not re-file the same claim: read the prior finding, address the dismissal reason, and pass new_information (what is genuinely new) when reporting again.",
				})
			}
		}
		if CurrentTriageAgentEnabled() {
			// The triager decides the status; host keyword gates must not.
			input.Status = db.FindingPending
			input.AcceptanceReason = ""
			blocked, gateNote, acceptanceReason = false, "", ""
		} else if blocked {
			input.Status = db.FindingQuarantined
			input.AcceptanceReason = acceptanceReason
		}
		if captureDowngrade && !blocked {
			input.Status = db.FindingNeedsEvidence
			input.AcceptanceReason = captureOffNote
		}
		var recorded *db.RecordedFinding
		if t.findingRecorder != nil {
			recorded, err = t.recordFinding(ctx, input, refs)
		} else if len(refs) > 0 {
			return actool.Errorf("traffic evidence storage is unavailable; the vulnerability was not recorded"), nil
		} else {
			recorded, err = t.ts.RecordFinding(ctx, input)
		}
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if t.notifyFinding != nil {
			iid := input.IntentID
			if iid <= 0 {
				iid = t.ownerNode
			}
			t.notifyFinding(iid, a.Summary)
		} else if t.notify != nil {
			t.notify()
		}
		if !blocked && recorded != nil && recorded.NodeID > 0 {
			var trefIDs []string
			for _, b := range recorded.Traffic.Bindings {
				if b.SnapshotID != "" {
					trefIDs = append(trefIDs, b.SnapshotID)
				}
			}
			t.autoRecordCapabilities(recorded.NodeID, a.Summary, a.Evidence, a.VulnClass, "observed", true, input.AssetIDs, trefIDs)
		}
		if impact.doubt != "" && recorded != nil && recorded.FindingID > 0 && t.ts != nil && t.ts.DB() != nil {
			note := impactPrefix + impact.doubt
			if r := []rune(note); len(r) > 1000 {
				note = string(r[:1000])
			}
			_, _ = t.ts.DB().RecordFindingCounterevidence(ctx, recorded.FindingID, note, t.worker)
		}
		t.writes.Findings++
		// Keep the first line's node-ID contract for existing reporter triggers.
		for i := range recorded.Traffic.Bindings {
			recorded.Traffic.Bindings[i].Snapshot.ReqHead = ""
			recorded.Traffic.Bindings[i].Snapshot.RespHead = ""
		}
		result := struct {
			*db.RecordedFinding
			EvidenceStatus    string   `json:"evidence_status"`
			EvidenceNote      string   `json:"evidence_note,omitempty"`
			AcceptanceStatus  string   `json:"acceptance_status,omitempty"`
			AcceptanceNote    string   `json:"acceptance_note,omitempty"`
			AcceptanceWarning []string `json:"acceptance_warnings,omitempty"`
			ImpactCheck       string   `json:"impact_check,omitempty"`
		}{RecordedFinding: recorded, EvidenceStatus: "bound", AcceptanceWarning: acceptanceWarnings, ImpactCheck: impact.doubt}
		if blocked {
			result.AcceptanceStatus = db.FindingQuarantined
			result.AcceptanceNote = gateNote
			if result.AcceptanceNote == "" {
				result.AcceptanceNote = acceptanceReason + ". The finding was recorded so nothing is lost, but it is quarantined: it is excluded from the report and the push alerts until an operator releases it. Do not report this class again; spend the budget on a class the program pays for."
			}
		} else if captureDowngrade {
			result.AcceptanceStatus = db.FindingNeedsEvidence
			result.AcceptanceNote = captureOffNote
		}
		if len(recorded.Traffic.Bindings) == 0 {
			result.EvidenceStatus = "not_bound"
			result.EvidenceNote = "vulnerability saved without bound traffic. TCP/no-packet cases may continue normally; if you already have verified HTTP traffic, bind it with the available bind_finding_traffic or the vulnerability page, then finish the evidence handoff. Do not create the vulnerability again."
			if !findingTrafficBindingEnabled() {
				result.EvidenceNote = "vulnerability saved. Agent automatic traffic binding is off, so traffic can be linked manually on the page."
			}
		}
		raw, _ := json.Marshal(result)
		if blocked {
			return actool.Text(fmt.Sprintf("finding recorded as QUARANTINED: %d\n%s", recorded.NodeID, raw)), nil
		}
		if captureDowngrade {
			return actool.Text(fmt.Sprintf("finding recorded as NEEDS_EVIDENCE (capture off): %d\n%s", recorded.NodeID, raw)), nil
		}
		return actool.Text(fmt.Sprintf("finding recorded: %d\n%s", recorded.NodeID, raw)), nil
	})
}

// recordFact writes a general exploration RESULT/conclusion (not a vuln, not a
// new asset) into the EXPLORATION graph, chained to the intent that produced it.
// This is the home for observations and — importantly — negative results
// ("port closed", "param not injectable", "no login found"). Such conclusions
// must NOT be stuffed into the asset graph via upsert_asset.
// factItem is one fact of record_fact, in batch or single form.
type factItem struct {
	Summary      string            `json:"summary"`
	Detail       string            `json:"detail"`
	Evidence     string            `json:"evidence"`   // one line of key evidence (command + key output lines) supporting the conclusion and easing later review
	Confidence   string            `json:"confidence"` // observed (seen directly) | inferred (inferred from symptoms) | verified
	Source       string            `json:"source"`     // target_response | tool_output | third_party_intel | operator_input | inference (default)
	IntentID     json.RawMessage   `json:"intent_id"`
	AssetIDs     []json.RawMessage `json:"asset_ids"`
	ClaimKey     string            `json:"claim_key"`   // optional explicit normalized claim key for dedupe/supersession
	Supersedes   json.RawMessage   `json:"supersedes"`  // optional prior fact id to supersede (never observed/verified with inferred)
	Contradicts  json.RawMessage   `json:"contradicts"` // optional prior fact id this fact contradicts
	EvidenceRefs []string          `json:"evidence_refs"`
}

// recordOneFact writes one fact node and links it to the intent (intent→yields→fact). defaultIntent is
// the batch default intent (used when this entry gives no intent_id).
func (t *ToolSet) recordOneFact(it factItem, defaultIntent int64) (int64, error) {
	res, err := t.recordOneFactResult(it, defaultIntent)
	return res.ID, err
}

// recordOneFactResult is recordOneFact plus the additive memory result
// (claim key, duplicate/superseded/conflict ids) for batch output.
func (t *ToolSet) recordOneFactResult(it factItem, defaultIntent int64) (db.FactMemoryResult, error) {
	var res db.FactMemoryResult
	if strings.TrimSpace(it.Summary) == "" {
		return res, fmt.Errorf("summary cannot be empty")
	}
	source, err := normalizeFactSource(it.Source)
	if err != nil {
		return res, err
	}
	intent := pid(it.IntentID)
	if intent <= 0 {
		intent = defaultIntent
	}
	if intent > 0 {
		node, err := t.ts.GetNode(intent)
		if err != nil || node == nil || node.Kind != db.KindIntent {
			return res, fmt.Errorf("intent_id must be an intent of this task (linked-task intents are read-only)")
		}
	}
	// Fact provenance / self-echo guard (ARTEX port): the declared source is
	// only a claim, so tie every fact to an activity of THIS intent. A fact the
	// server cannot corroborate is still stored (never dropped), but loses the
	// authority its source and confidence implied: it is recorded as
	// inference/inferred and marked unverified, so prove_goal refuses it even
	// if the model labelled it observed. Text the agent wrote into a tool's
	// input (heredoc, echo, printf, file write read back) is not an observation.
	prov, provActivity, provNote := t.factProvenance(source, it.Evidence, intent)
	confidence := strings.TrimSpace(it.Confidence)
	if confidence == "" {
		confidence = db.FactConfidenceObserved
	}
	if prov == factProvenanceUnverified {
		if source == factSourceTargetResponse || source == factSourceToolOutput || source == factSourceOperatorInput {
			source = factSourceInference
		}
		if strings.EqualFold(confidence, db.FactConfidenceObserved) {
			confidence = db.FactConfidenceInferred
		}
	}
	anchors := pidList(it.AssetIDs)
	var id int64
	if t.ts != nil && t.ts.DB() != nil {
		conf := confidence
		// F3 (slice-3 review): agents may record observed/inferred facts only.
		// "verified" is reserved for operator/evidence-gated writes and cannot be
		// minted through record_fact.
		if strings.EqualFold(conf, db.FactConfidenceVerified) {
			return res, fmt.Errorf("confidence \"verified\" is reserved for operator/evidence-gated writes; agents may record observed or inferred facts")
		}
		res, err = t.ts.DB().RecordFactMemory(context.Background(), db.FactMemoryInput{
			ExplorationID: t.ts.ID(), Summary: it.Summary, Detail: it.Detail, Evidence: strings.TrimSpace(it.Evidence),
			Confidence: conf, Source: source, Provenance: prov, ProvenanceNote: provNote,
			ClaimKey: it.ClaimKey, SupersedesFactID: pid(it.Supersedes), ContradictsFactID: pid(it.Contradicts),
			EvidenceRefs: it.EvidenceRefs, Anchors: anchors, Origin: t.worker, Priority: 5,
		})
		if err != nil {
			return res, err
		}
		id = res.ID
		// RecordFactMemory has no field for the cited activity id; attach it to
		// the freshly written node (never overwrite a deduplicated existing fact).
		if provActivity > 0 && !res.Duplicate {
			if perr := t.ts.SetNodePayloadFields(id, map[string]any{"provenance_activity_id": provActivity}); perr != nil {
				return res, perr
			}
		}
	} else {
		payload := map[string]any{"summary": it.Summary, "source": source, "provenance": prov}
		if it.Detail != "" {
			payload["detail"] = it.Detail
		}
		if e := strings.TrimSpace(it.Evidence); e != "" {
			payload["evidence"] = e
		}
		if confidence != "" {
			payload["confidence"] = confidence
		}
		if provActivity > 0 {
			payload["provenance_activity_id"] = provActivity
		}
		if provNote != "" {
			payload["provenance_note"] = provNote
		}
		id, err = t.ts.AddNode(db.KindFact, payload, 5, "confirmed", t.worker, anchors)
		if err != nil {
			return res, err
		}
		res = db.FactMemoryResult{ID: id, Node: db.Node{ID: id, Kind: db.KindFact}}
	}
	if intent > 0 {
		_ = t.ts.Link(intent, db.RelYields, id) // chain: intent -> fact
	}
	if t.ts != nil && t.ts.DB() != nil && t.taskID > 0 {
		var primaryAsset int64
		if len(anchors) > 0 {
			primaryAsset = anchors[0]
		}
		if obs, ok := extractObservationFromFact(t.taskID, t.ts.ID(), intent, id, t.worker, it.Summary, it.Detail, primaryAsset); ok {
			_ = t.ts.DB().RecordObservation(context.Background(), obs)
		}
	}
	t.autoRecordCapabilities(id, it.Summary, it.Detail, "", confidence, false, anchors, nil)
	if !res.Duplicate {
		t.writes.Facts++
	}
	return res, nil
}

func (t *ToolSet) recordFact() actool.CoreTool {
	return t.writeExpTool("record_fact", "Write exploration [facts/conclusions] into the exploration graph, linked to the intent that produced them (intent_id). Use it to record exploration results - both [positive conclusions] such as fingerprints/enumeration, and [negative conclusions] such as 'port closed'/'parameter not injectable'/'no login entry found'.\n"+
		"⚠️Summarize the multiple observations of one exploration into [one fact] instead of splitting them up; wherever they can be merged into one fact, use one: summary = one summarizing sentence of this conclusion, detail = the related details (may contain several specific items). Example: a fingerprint intent → one fact {summary:'identified X site's tech stack and response characteristics', detail:'nginx 1.25 / Vue3 / 200 / title=.. / body_len=..'}, rather than one entry each for status code, fingerprint, and title. One intent usually produces only one fact; splitting too finely makes the graph grow without bound.\n"+
		"★The facts array is for writing several [distinct] conclusions at once (each may omit intent_id to use the top-level intent_id). Returns an ids array the same length and order as facts.\n"+
		"⚠️Write only conclusions you [actually saw] in tool output; do not fill in gaps. evidence and confidence exist to keep inaccurate conclusions from polluting the graph:\n"+
		"  · evidence = the [one line] of key evidence supporting this conclusion (command + the one or two output lines that best prove it); **keep it brief** - the details are already in detail, do not paste large output blocks here.\n"+
		"  · confidence = observed (seen directly in the output) | inferred (inferred from symptoms).\n"+
		"  · **Negative conclusions** (not injectable/port closed/no entry found etc.) state only \"what was observed + a tentative reading\" - state what you actually saw, and let the Planner decide globally whether to abandon the direction; always give evidence, mark inferred when the means were not exhausted or the evidence is weak (including probing only once, or merely looking like it), and mark observed only when truly exhausted and seen directly.",
		obj(map[string]any{
			"facts":         map[string]any{"type": "array", "description": "[Use when there are several distinct conclusions] Fact array; element fields are the same as the top-level fields below (summary/detail/evidence/confidence/intent_id/asset_ids); omitting intent_id falls back to the top-level intent_id. The returned ids have the same length and order as this array.", "items": map[string]any{"type": "object"}},
			"summary":       str("[One summarizing sentence] of this exploration's conclusion (a distillation of detail)"),
			"intent_id":     idp("intent id that produced this fact (the intent you claimed; the default for all entries in a batch)"),
			"detail":        str("Related details of this fact: write all the observations of this exploration here"),
			"evidence":      str("[One line of] key evidence: the command + the one or two output lines that best prove the conclusion. Keep it brief; do not paste large output (details belong in detail)."),
			"confidence":    str("observed (seen directly in the output) | inferred (inferred from symptoms). Verified is reserved for operator/evidence-gated writes and is refused here. Negative conclusions must be labeled honestly."),
			"source":        str("Where the evidence comes from: tool_output (a tool's own result; evidence must quote that recorded tool output verbatim), operator_input (a human operator's statement), target_response (content the target returned), third_party_intel (external OSINT/CVE data), or inference (your own reasoning; default). The server ties tool_output evidence to a recorded tool_result of the same intent and stores the fact unverified when it cannot; text you wrote into a tool's input (heredoc/echo/printf/file read-back) is not an observation."),
			"asset_ids":     map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "Related asset ids (optional, 0/1/several): which assets this fact involves"},
			"claim_key":     str("optional normalized claim key for dedupe/supersession (defaults to the normalized summary)"),
			"supersedes":    idp("optional prior fact id this fact supersedes (inferred writes never override observed/verified evidence; they record a conflict instead)"),
			"contradicts":   idp("optional prior fact id this fact contradicts (both remain current as conflicting)"),
			"evidence_refs": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional evidence reference identifiers"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Facts    []factItem      `json:"facts"`
				Fact     json.RawMessage `json:"fact"` // legacy/alias accepted from live workers: {"fact":[{...}]} or {"fact":{...}}
				factItem                 // single mode + batch default intent_id
			}
			if uerr := json.Unmarshal(in, &a); uerr != nil {
				return actool.Errorf("record_fact: invalid JSON: " + uerr.Error()), nil
			}
			// Live workers sometimes send the array under the singular key "fact";
			// unknown keys were ignored silently and the empty single item failed
			// with the misleading "summary cannot be empty" (task 83 work#2).
			if len(a.Facts) == 0 && len(a.Fact) > 0 && string(a.Fact) != "null" {
				var arr []factItem
				if json.Unmarshal(a.Fact, &arr) == nil {
					a.Facts = arr
				} else {
					var one factItem
					if json.Unmarshal(a.Fact, &one) == nil {
						a.Facts = []factItem{one}
					} else {
						return actool.Errorf(`record_fact: "fact" must be an object or array of fact objects; use facts:[{...}]`), nil
					}
				}
			}
			batch := len(a.Facts) > 0
			items := a.Facts
			if !batch {
				items = []factItem{a.factItem}
			}
			defaultIntent := pid(a.factItem.IntentID) // top-level intent_id = batch default
			if defaultIntent <= 0 {
				defaultIntent = t.runningIntent()
			}

			ids := make([]int64, len(items))
			results := make([]db.FactMemoryResult, len(items))
			errs := map[string]string{}
			for i, it := range items {
				res, err := t.recordOneFactResult(it, defaultIntent)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				results[i] = res
				ids[i] = res.ID
			}

			if !batch { // single: keep the legacy string unless memory fields are relevant
				if e, bad := errs["0"]; bad {
					if strings.Contains(e, "summary cannot be empty") {
						e += ` (pass top-level "summary" or "facts":[{"summary":...}]; note the array key is "facts", not "fact")`
					}
					return actool.Errorf(e), nil
				}
				it := items[0]
				res := results[0]
				additive := res.Duplicate || len(res.SupersededFactIDs) > 0 || len(res.ConflictFactIDs) > 0 || it.ClaimKey != "" || pid(it.Supersedes) > 0 || pid(it.Contradicts) > 0 || len(it.EvidenceRefs) > 0
				if !additive {
					return actool.Text(fmt.Sprintf("fact recorded: %d", ids[0])), nil
				}
				out := map[string]any{"id": ids[0], "claim_key": res.ClaimKey, "duplicate": res.Duplicate}
				if len(res.SupersededFactIDs) > 0 {
					out["superseded_fact_ids"] = res.SupersededFactIDs
				}
				if len(res.ConflictFactIDs) > 0 {
					out["conflict_fact_ids"] = res.ConflictFactIDs
				}
				return jsonResult(out)
			}
			out := map[string]any{"ids": ids}
			claimKeys := make([]string, len(items))
			superseded := map[string][]int64{}
			conflicts := map[string][]int64{}
			duplicates := map[string]bool{}
			for i, res := range results {
				if res.ID == 0 {
					continue
				}
				claimKeys[i] = res.ClaimKey
				if res.Duplicate {
					duplicates[strconv.Itoa(i)] = true
				}
				if len(res.SupersededFactIDs) > 0 {
					superseded[strconv.Itoa(i)] = res.SupersededFactIDs
				}
				if len(res.ConflictFactIDs) > 0 {
					conflicts[strconv.Itoa(i)] = res.ConflictFactIDs
				}
			}
			out["claim_keys"] = claimKeys
			if len(superseded) > 0 {
				out["superseded_fact_ids"] = superseded
			}
			if len(conflicts) > 0 {
				out["conflict_fact_ids"] = conflicts
			}
			if len(duplicates) > 0 {
				out["duplicates"] = duplicates
			}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

type hintItem struct {
	Text        string            `json:"text"`
	Hint        string            `json:"hint"` // legacy/alias accepted from live workers: {"hint":"..."} means text
	Detail      string            `json:"detail"`
	AssetIDs    []json.RawMessage `json:"asset_ids"`
	TrafficRefs []db.TrafficRef   `json:"traffic_refs"`
}

// addOneHint attaches one hint node (active/human) to the exploration graph, optionally anchored to assets, and returns the id plus the normalized single-line gist (after the `hint` alias and foldHintGist). Callers must use the returned gist for truncation/notification: the original item may have carried the text only under the `hint` alias or as an over-long/multi-line brief.
func (t *ToolSet) addOneHint(it hintItem) (int64, string, error) {
	if len(it.TrafficRefs) > 0 && !findingTrafficBindingEnabled() {
		return 0, "", fmt.Errorf("Agent automatic traffic binding is off, so a hint carrying traffic_refs was not saved; enable it in system settings, or hand off text only")
	}
	if strings.TrimSpace(it.Text) == "" && strings.TrimSpace(it.Hint) != "" {
		it.Text = it.Hint
	}
	// 3-layer contract (P3), mirrored from add_intent: the hint text is a
	// single-line gist of at most 280 runes; longer briefs go in detail.
	// Models kept sending the whole brief as text (56 failures across four
	// tasks), so fold the overflow into detail deterministically instead of
	// rejecting the hint; the full original brief is preserved in payload.detail.
	it.Text, it.Detail = foldHintGist(it.Text, it.Detail)
	if err := validateGist("text", it.Text); err != nil {
		return 0, "", err
	}
	var anchors []int64
	for _, raw := range it.AssetIDs {
		if tid := pid(raw); tid > 0 {
			anchors = append(anchors, tid)
		}
	}
	refs, err := db.NormalizeTrafficRefs(it.TrafficRefs)
	if err != nil {
		return 0, "", err
	}
	payload := map[string]any{"text": it.Text}
	if strings.TrimSpace(it.Detail) != "" {
		payload["detail"] = it.Detail // full brief lives here; overviews render text only (P3)
	}
	if len(refs) > 0 {
		payload["traffic_refs"] = refs
	}
	// Waking the planner is not done per entry here - addHint fires it once after the whole batch is written (carrying the hint gists),
	// so one add_hint with several hints does not spam the planner's trigger line once per hint.
	id, err := t.ts.AddNode(db.KindHint, payload, 0, "active", "human", anchors)
	if err != nil {
		return 0, "", err
	}
	return id, it.Text, nil
}

// foldHintGist turns an oversized or multi-line hint text into a valid ≤280
// rune single-line gist and preserves the complete original brief in detail.
// Text that already satisfies the gist contract is returned untouched.
func foldHintGist(text, detail string) (gist, detailOut string) {
	raw := strings.TrimSpace(text)
	if raw == "" {
		return text, detail
	}
	if utf8.RuneCountInString(raw) <= gistMaxRunes && !strings.ContainsAny(raw, "\r\n") {
		return raw, detail
	}
	flat := strings.Join(strings.Fields(raw), " ")
	runes := []rune(flat)
	if len(runes) > gistMaxRunes {
		runes = runes[:gistMaxRunes-1]
		flat = strings.TrimRight(string(runes), " ") + "…"
	}
	if strings.TrimSpace(detail) == "" {
		detailOut = raw
	} else {
		detailOut = raw + "\n\n" + detail
	}
	return flat, detailOut
}

type goalItem struct {
	Text      string `json:"text"`
	VulnClass string `json:"vulnclass"`
	// GoalMode is the explicit proof mode: "open_ended" (the goal requires
	// exhausting all hunting directions and in-scope coverage; one finding never
	// proves it, and no finite intent cap applies) or "finite" (a concrete
	// deliverable proven by its own evidence, even if the text says "as many ...
	// as possible"). Empty keeps legacy wording inference.
	GoalMode string `json:"goal_mode,omitempty"`
	// CoverageMinPct is the share of in-scope assets that must be tested before this goal
	// can be proven. Zero means the goal has no quota, which is the historical behaviour.
	CoverageMinPct float64 `json:"coverage_min_pct"`
	// Target is the declared asset(s) the goal is about (hosts or host/path trees).
	Target []string `json:"target,omitempty"`
	// SuccessCriteria is the observable condition that makes the goal provable. Required:
	// a goal without a criterion is the main reason goals stay open forever (117/133 open).
	SuccessCriteria string `json:"success_criteria"`
	// ProofRequired names the evidence bar (e.g. "two-account cross-tenant repro").
	ProofRequired string `json:"proof_required,omitempty"`
	// MinSeverity is the minimum finding severity that can prove this goal
	// (low/medium/high/critical). Empty keeps the legacy text-inference bar.
	MinSeverity string `json:"min_severity,omitempty"`
	// BudgetMaxIntents caps how many intents may be spent trying to prove this goal.
	BudgetMaxIntents int `json:"budget_max_intents,omitempty"`
}

// validateGoalItem enforces the structured-goal contract. Historical goals without a
// criterion remain in the graph, but new goals must be executable specs.
func validateGoalItem(it goalItem) error {
	if strings.TrimSpace(it.Text) == "" {
		return fmt.Errorf("text cannot be empty")
	}
	if len(strings.TrimSpace(it.SuccessCriteria)) < 12 {
		return fmt.Errorf("success_criteria is required: state the observable condition that proves the goal (e.g. 'a verified finding on host X with a reproducible PoC and cross-account impact')")
	}
	if it.BudgetMaxIntents < 0 {
		return fmt.Errorf("budget_max_intents cannot be negative")
	}
	if raw := strings.TrimSpace(it.GoalMode); raw != "" && NormalizeGoalMode(raw) == "" {
		return fmt.Errorf("goal_mode must be %q (exhaustive hunt: needs exhaustion and no intent cap) or %q (concrete deliverable: proven by its own evidence), got %q", GoalModeOpenEnded, GoalModeFinite, raw)
	}
	if sev := strings.ToLower(strings.TrimSpace(it.MinSeverity)); sev != "" {
		if goalSevRank[sev] == 0 {
			return fmt.Errorf("min_severity must be low, medium, high or critical, got %q", it.MinSeverity)
		}
	}
	if len(it.Target) > 4 {
		return fmt.Errorf("a goal is a product area, not a host list: %d targets given; split into area goals (one product family per goal, at most 3 targets, vulnerability classes belong to checks/intents)", len(it.Target))
	}
	if len(it.Text) > 400 {
		return fmt.Errorf("goal text is %d chars: state one product area in a single sentence; move classes/mechanisms to success_criteria or the planner's checks", len(it.Text))
	}
	return nil
}

// addOneGoal attaches one goal node (open) to the exploration graph: linked to the task root (the origin fact, rel spawns).
// origin comes from t.worker (default system): writes from the goals decomposer are recorded as "goals", those from the main agent at runtime as
// "human". Waking the planner is done once by setGoals after the whole batch is written (see below); this function only persists.
func (t *ToolSet) addOneGoal(it goalItem) (int64, error) {
	if err := validateGoalItem(it); err != nil {
		return 0, err
	}
	text := strings.TrimSpace(it.Text)
	payload := map[string]any{"text": text}
	if len(it.Target) > 0 {
		payload["target"] = it.Target
	}
	payload["success_criteria"] = strings.TrimSpace(it.SuccessCriteria)
	if pr := strings.TrimSpace(it.ProofRequired); pr != "" {
		payload["proof_required"] = pr
	}
	if sev := strings.ToLower(strings.TrimSpace(it.MinSeverity)); sev != "" {
		payload["min_severity"] = sev
	}
	// goal_mode is persisted in canonical form; open_ended hunts never carry a
	// finite intent cap (the cap would close the hunt before exhaustion).
	goalMode := NormalizeGoalMode(it.GoalMode)
	if goalMode != "" {
		payload["goal_mode"] = goalMode
	}
	if it.BudgetMaxIntents > 0 && goalMode != GoalModeOpenEnded {
		payload["budget_max_intents"] = it.BudgetMaxIntents
	}
	if vc := strings.TrimSpace(it.VulnClass); vc != "" {
		payload["vulnclass"] = vc
	}
	if it.CoverageMinPct > 0 {
		pct := it.CoverageMinPct
		if pct > 100 {
			pct = 100
		}
		payload["coverage_min_pct"] = pct
	}
	origin := t.worker
	if origin == "" {
		origin = "system"
	}
	payload["source"] = "derived" // provenance: written by the decomposer, not the fallback
	id, err := t.ts.AddNode(db.KindGoal, payload, 0, "open", origin, nil)
	if err != nil {
		return 0, err
	}
	if of, _ := t.ts.OriginFactID(); of > 0 && id > 0 {
		_ = t.ts.Link(of, db.RelSpawns, id) // goals descend from the task root (origin fact)
	}
	return id, nil
}

// setGoals adds exploration goals (goal nodes) to [this task]. It is both the goal decomposer's submit tool and the main
// agent's runtime tool for adding goals - the same managed tool, whose description/schema can be edited in the web UI and bound per agent.
func (t *ToolSet) setGoals() actool.CoreTool {
	return writeTool("set_goals",
		"Add an exploration goal (goal) to [this task]. A goal = a final deliverable/verifiable result, not an attack step or reconnaissance action.\n"+
			"★Prefer batches: put several goals in the goals array and submit them at once; the returned ids have the same length and order (failed items have id=0, details in errors). For a single one, omit goals and give the top-level text directly.\n"+
			"vulnclass is optional: the corresponding vulnerability class (e.g. SQLi/IDOR); leave it empty for business-logic goals. Whether a goal is achieved is judged and marked met by the system; this tool only adds them.\n"+
			"goal_mode is explicit and overrides wording: set \"open_ended\" when the operator asks for an exhaustive/open-ended hunt (e.g. 'find as many ... as possible', 'find all exploitable vulnerabilities', the default hunt); such a goal requires exhaustion (frontier drained + in-scope coverage complete) and is never proven by one finding, and it carries no budget_max_intents cap. Use \"finite\" for a concrete deliverable or capture, which closes on its own proof even if its text says 'as many ... as possible'.",
		obj(map[string]any{
			"goals":              map[string]any{"type": "array", "description": "[Prefer this] Array of goals to add, processed in order. Each element: text (required, one independently verifiable final goal) + success_criteria (required) + goal_mode (open_ended|finite) + vulnclass (optional). The returned ids have the same length and order as this array.", "items": map[string]any{"type": "object"}},
			"text":               str("[single] one independently verifiable final goal"),
			"vulnclass":          str("[single] the corresponding vulnerability class (when clear), e.g. SQLi/IDOR; business-logic goals may leave it empty"),
			"goal_mode":          map[string]any{"type": "string", "enum": []string{GoalModeOpenEnded, GoalModeFinite}, "description": "Explicit proof mode: open_ended = exhaustive hunt (requires exhaustion, no single-finding proof, no budget cap); finite = concrete deliverable proven by its own evidence. Overrides wording; omit only for legacy goals."},
			"target":             map[string]any{"type": "array", "items": str("declared in-scope host or host/path tree"), "description": "Assets this goal is about (optional but strongly recommended)."},
			"success_criteria":   str("REQUIRED: the observable condition that proves the goal (e.g. 'a verified finding on host X with a reproducible PoC and cross-account impact'). A goal without a criterion will not be accepted."),
			"proof_required":     str("Optional evidence bar, e.g. 'two-account cross-tenant repro' or 'unauth read of another user's data'."),
			"min_severity":       map[string]any{"type": "string", "enum": []string{"low", "medium", "high", "critical"}, "description": "Optional minimum finding severity that can prove this goal (low/medium/high/critical); empty keeps legacy text inference."},
			"budget_max_intents": intp("Optional explicit cap on intents spent trying to prove this goal. Omit by default; never invent a cap for a finite goal. Ignored for open_ended goals."),
			"coverage_min_pct":   num("Optional: the share (0-100) of in-scope assets that must be tested before this goal can be proven. Set it when the goal is about coverage of a scope, for example a full hunt on one program. Omit it for goals about a single target."),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("set_goals not enabled: ExplorationStore is not initialized"), nil
			}
			var a struct {
				Goals    []goalItem `json:"goals"`
				goalItem            // single mode: top-level text/vulnclass
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Goals) > 0
			items := a.Goals
			if !batch {
				items = []goalItem{a.goalItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			var addedTexts []string
			for i, it := range items {
				id, err := t.addOneGoal(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				addedTexts = append(addedTexts, strings.TrimSpace(it.Text))
			}
			if len(addedTexts) > 0 {
				// Wake the planner (once per batch). Prefer notifyGoal: one set_goals records a single "the human added
				// N goals: ..." trigger instead of one line per goal; the decomposer/worker have no such callback → fall back to a plain notify (the decomposer
				// does not even have notify at round-0, i.e. a no-op, because the planner has not started yet).
				switch {
				case t.notifyGoal != nil:
					t.notifyGoal(addedTexts)
				case t.notify != nil:
					t.notify()
				}
				// Adding a goal while the main agent runs → pull a completed/paused task back to running so it keeps going (the terminal gate
				// swallows a plain notify, so an explicit revival is required). Only mainagent wires this callback; it is nil for the decomposer/worker.
				if t.resumeTask != nil {
					t.resumeTask()
				}
			}

			if !batch { // single: keep the original return
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("goal added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

type constraintItem struct {
	Text string `json:"text"`
	Type string `json:"type"` // allow | deny
}

// addOneConstraint persists one operation constraint to task_constraints. origin comes from t.worker (default system):
// the decomposer writes "goals", the main agent writes "human".
func (t *ToolSet) addOneConstraint(it constraintItem) (int64, error) {
	text := strings.TrimSpace(it.Text)
	if text == "" {
		return 0, fmt.Errorf("text cannot be empty")
	}
	kind := strings.TrimSpace(strings.ToLower(it.Type))
	if kind == "" {
		kind = "deny" // treat as forbidden by default: more conservative when the type is unlabeled
	}
	if kind != "allow" && kind != "deny" {
		return 0, fmt.Errorf("type must be allow or deny")
	}
	return t.ts.AddConstraint(kind, text, t.worker)
}

// setConstraints adds operation constraints to [this task] (allow = what may be done / deny = what may not be done). It is both the goal
// decomposer's round-0 constraint-extraction submit tool and the main agent's runtime tool for adding constraints - the same managed tool, whose
// description/schema can be edited in the web UI and bound per agent. Constraints are injected into the planner/worker system prompt to bound exploration.
func (t *ToolSet) setConstraints() actool.CoreTool {
	return writeTool("set_constraints",
		"Add operation constraints to [this task] to frame the exploration boundary: type=allow (operations that may be done) or deny (operations that may not).\n"+
			"A constraint = a rule about \"which operations may/may not be performed\" (e.g. 'test only the current port, do not scan other ports', 'no write operations against the production database', 'passive reconnaissance only'); it is not a goal and not an attack step.\n"+
			"★Prefer batches: put several in the constraints array and submit them at once; the returned ids have the same length and order (failed items have id=0, details in errors). For a single one, omit constraints and give the top-level text/type directly.\n"+
			"Register only the constraints [explicitly written] in the task goal/description; do not invent any. When the type is unclear use deny (more conservative).",
		obj(map[string]any{
			"constraints": map[string]any{"type": "array", "description": "[Prefer this] Array of constraints to add, processed in order. Each element: text (required, one constraint) + type (allow|deny). The returned ids have the same length and order as this array.", "items": map[string]any{"type": "object"}},
			"text":        str("[single] the content of one operation constraint"),
			"type":        str("[single] allow (permitted) or deny (forbidden); defaults to deny"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("set_constraints not enabled: ExplorationStore is not initialized"), nil
			}
			var a struct {
				Constraints    []constraintItem `json:"constraints"`
				constraintItem                  // single mode: top-level text/type
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Constraints) > 0
			items := a.Constraints
			if !batch {
				items = []constraintItem{a.constraintItem}
			}
			ids := make([]int64, len(items))
			errs := map[string]string{}
			for i, it := range items {
				id, err := t.addOneConstraint(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
			}
			if !batch { // single: keep the simple return
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("constraint added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) addHint() actool.CoreTool {
	return t.writeExpTool("add_hint", "Attach a strategic hint from the human/main agent to the exploration graph; the Planner reads it the next time it generates intents.\n"+
		"★Prefer batches: put several hints in the hints array and submit them at once (fewer round trips than calling one by one). Returns an ids array the same length and order as hints (failed items have id=0, details in errors). For a single one, omit hints and give the top-level text directly. A long or multi-line text is folded into detail automatically: the text becomes a ≤280-rune single-line gist and the full original brief is preserved in detail.",
		obj(map[string]any{
			"hints":        map[string]any{"type": "array", "description": "[Prefer this] Array of hints to add, processed in order. Each element has the same fields as the top-level fields below (text/detail/asset_ids/traffic_refs). The returned ids have the same length and order as this array.", "items": obj(map[string]any{"text": str("hint gist: single line, at most 280 runes"), "hint": str("alias for text"), "detail": str("optional full hint brief; stored on the payload, fetched via node_detail, never rendered in overviews"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "traffic_refs": HintTrafficSchema()})},
			"text":         str("[single] hint gist: one short single-line gist of at most 280 runes, e.g. 'focus on post-authentication endpoints'. Longer briefs go in detail."),
			"hint":         str("[alias for text] accepted for compatibility; use text"),
			"detail":       str("[single] Optional full hint brief (evidence, rationale, reproduction). Stored on the hint payload and fetched via node_detail; overviews render only the text gist."),
			"traffic_refs": HintTrafficSchema(),
			"asset_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "anchored asset ids (optional, 0/1/several)"},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Hints    []hintItem `json:"hints"`
				hintItem            // single mode: top-level text/asset_ids
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Hints) > 0
			items := a.Hints
			if !batch {
				items = []hintItem{a.hintItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			var addedTexts []string
			for i, it := range items {
				id, gist, err := t.addOneHint(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				// Use the normalized gist returned by addOneHint: the item's raw
				// Text is empty when the caller used the `hint` alias or was
				// folded from a multi-line/over-long brief.
				addedTexts = append(addedTexts, gist)
			}
			if len(addedTexts) > 0 {
				// Wake the planner (once per batch). Prefer notifyHint: one add_hint records a single "the human added
				// N strategic hints: ..." trigger, so the planner knows "this round was fired by a new hint" and sees the hint content;
				// when that callback is not wired, fall back to a plain notify (a bare wake; the hint is still folded into the graph for it to read).
				switch {
				case t.notifyHint != nil:
					t.notifyHint(addedTexts)
				case t.notify != nil:
					t.notify()
				}
			}

			if !batch { // single: keep the original return
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("hint added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

// killWorkTool lets the planner terminate a single running work (by intent id).
func (t *ToolSet) killWorkTool() actool.CoreTool {
	return t.writeExpTool("kill_work", "Terminate one running intent (work). Use it to call off a drifting/pointless exploration; the terminated intent is marked stopped and is not claimed again automatically. The worker is first given a short grace (~90s) to write what it has already found as facts (the kill notice is injected like a steer correction), then it is cancelled. Use get_worker_output first to see what it is doing before deciding.",
		obj(map[string]any{"intent_id": idp("intent id to terminate (= the work handle)")}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.killWork == nil {
				return actool.Errorf("kill_work is currently unavailable"), nil
			}
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id is required"), nil
			}
			node, err := t.ts.GetNode(id)
			if err != nil || node == nil || node.Kind != db.KindIntent {
				return actool.Errorf("intent_id must be an intent of this task (linked-task intents are read-only)"), nil
			}
			if err := t.killWork(id); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("termination requested for intent %d — the worker is told to write what it found first and is stopped within ~90s", id)), nil
		})
}

// steerWorkTool lets the planner inject a mid-run course-correction into a running
// work WITHOUT killing it: the message reaches the worker before its next tool call,
// which re-plans its next step (already-gathered context is kept). For in-intent
// nudges ("stop doing X, focus on Y"); if the whole direction is wrong use kill_work + a new intent.
// ErrWorkNotRunning marks a work-control conflict where the intent is no longer
// running (finished, stopped, or never claimed). Steer/kill should report that as
// guidance, not as a tool error: it is a normal race with a finishing worker.
var ErrWorkNotRunning = errors.New("intent has no running work")

// steerWorkOutcome maps a steer_work error to the tool result the planner sees.
func steerWorkOutcome(id int64, err error) actool.Result {
	if errors.Is(err, ErrWorkNotRunning) {
		return actool.Text(fmt.Sprintf("intent %d is no longer running (it finished or was never claimed), so there is nothing to steer. If you want another angle on it, dispatch a new intent with add_intent.", id))
	}
	if err != nil {
		return actool.Errorf(err.Error())
	}
	return actool.Text(fmt.Sprintf("course correction injected into the work of intent %d (takes effect at its next step)", id))
}

func (t *ToolSet) steerWorkTool() actool.CoreTool {
	return t.writeExpTool("steer_work", "Inject a real-time course correction into a running intent (work) without interrupting it or losing progress: the worker receives your instruction before its next action and adjusts accordingly. Use it for [in-intent] corrections like 'stop doing X, focus on Y'; if the whole direction is wrong, use kill_work and dispatch a new intent instead. It is best to call get_worker_output first to see what it is doing.",
		obj(map[string]any{
			"intent_id": idp("intent id to steer (= the work handle)"),
			"message":   str("the course correction for the worker, stating clearly what to stop and what to turn to"),
		}, "intent_id", "message"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.steerWork == nil {
				return actool.Errorf("steer_work is currently unavailable"), nil
			}
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
				Message  string          `json:"message"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id is required"), nil
			}
			node, err := t.ts.GetNode(id)
			if err != nil || node == nil || node.Kind != db.KindIntent {
				return actool.Errorf("intent_id must be an intent of this task (linked-task intents are read-only)"), nil
			}
			if strings.TrimSpace(a.Message) == "" {
				return actool.Errorf("message is required"), nil
			}
			return steerWorkOutcome(id, t.steerWork(id, a.Message)), nil
		})
}

// workerTraceIntentError explains an invalid get_worker_trace/get_worker_output
// intent id. Workers sometimes pass a fact/finding/hint node id they just read;
// naming the actual node kind (and the tool to use for it) is more actionable
// than the old generic "does not belong to this task" message.
func workerTraceIntentError(id int64, node *db.Node) string {
	if node == nil {
		return fmt.Sprintf("intent_id %d is not a node of this task or a directly linked task; pass an intent id (the work handle from graph_overview/list_assets), not a foreign-task id", id)
	}
	if node.Kind != db.KindIntent {
		return fmt.Sprintf("intent_id %d is a %s node, not an intent; get_worker_trace/get_worker_output/search_all_worker_traces take an intent id (the work handle) — use node_detail or traffic_get for findings/facts/hints/assets", id, node.Kind)
	}
	return fmt.Sprintf("intent_id %d is not an intent of this task", id)
}

// getWorkerOutput returns a work's final (or as-of-abort) conclusion text by intent id.
func (t *ToolSet) getWorkerOutput() actool.CoreTool {
	return t.readExpTool("get_worker_output", "Fetch the final output conclusion of one intent (work) of this task or a directly linked task. Linked-task results carry source_task_id/inherited=true and are read-only. A normal finish returns its summary; a terminated (stopped)/failed work returns its last output as of the abort.",
		obj(map[string]any{"intent_id": idp("intent id (= the work handle)")}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id is required"), nil
			}
			intentNode, err := t.ts.GetNodeWithSources(id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if intentNode == nil || intentNode.Kind != db.KindIntent {
				return actool.Errorf(workerTraceIntentError(id, intentNode)), nil
			}
			acts, _, err := t.ts.ActivityListWithSources(id, 0, 1000)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var chosen, fallback *db.Activity
			for i := range acts {
				switch acts[i].Kind {
				case "result":
					chosen = &acts[i]
					fallback = &acts[i]
				case "text":
					fallback = &acts[i]
				}
			}
			pick := chosen
			if pick == nil {
				pick = fallback
			}
			if pick == nil {
				if intentNode.Inherited {
					return jsonResult(inheritedMap(map[string]any{
						"intent_id": id, "final_text": "(this work has no output yet)",
					}, intentNode.SourceTaskID))
				}
				return actool.Text("(this work has no output yet)"), nil
			}
			detail, _ := t.ts.ActivityDetailWithSources(pick.ID)
			if detail == "" {
				detail = pick.Summary
			}
			result := map[string]any{
				"intent_id": id, "final_text": detail,
				"summary": pick.Summary, "is_error": pick.IsError,
			}
			if intentNode.Inherited {
				inheritedMap(result, intentNode.SourceTaskID)
			}
			return jsonResult(result)
		})
}

// traceSteps renders summary-only trace rows, re-truncating each summary to 100
// chars — the stored summary is capped at 200 for the UI transcript; the trace
// tools want it tighter since a whole work's step list is many rows.
func traceSteps(acts []db.Activity) []map[string]any {
	steps := make([]map[string]any, 0, len(acts))
	for i := range acts {
		step := map[string]any{
			"step_id": acts[i].ID, "kind": acts[i].Kind, "tool": acts[i].Tool,
			"is_error": acts[i].IsError, "summary": firstLine(acts[i].Summary, 100),
		}
		if acts[i].Inherited {
			inheritedMap(step, acts[i].SourceTaskID)
		}
		steps = append(steps, step)
	}
	return steps
}

// getWorkerTrace exposes a work's execution PROCESS (not just its final output):
// list step summaries, keyword-search within one work, or pull full detail of a
// few specific steps. Thinking steps are excluded everywhere.
func (t *ToolSet) getWorkerTrace() actool.CoreTool {
	return t.readExpTool("get_worker_trace",
		"Inspect the [execution process] of one intent (work) (unlike get_worker_output, which gives only the final conclusion). Three usages:\n"+
			"1. intent_id only → return the summary stream of each step of that work (summary ≤ 100 chars, with step_id; only an outline of actions, no full output);\n"+
			"2. intent_id + q → return only the summaries of steps matching the keyword (searched in both summaries and full output; still only summaries - use 3 to see content);\n"+
			"3. intent_id + step_ids → return the full content (detail) of those steps; at most 5 per call, and beyond that only the first 5 are returned with the rest reported in notice/omitted_step_ids.\n"+
			"Typical flow: use 1/2 first to locate the step_id of a suspicious step, then 3 to fetch its full output. Thinking steps are excluded. Historical traces of directly linked tasks are supported; their results carry source_task_id/inherited=true and are read-only.",
		obj(map[string]any{
			"intent_id": idp("intent id (= the work handle)"),
			"q":         str("keyword: return only steps whose summary/full output matches it (optional; mutually exclusive with step_ids)"),
			"step_ids":  map[string]any{"type": "array", "items": map[string]any{"type": []any{"integer", "string"}}, "description": "step_ids whose full content to fetch (from the 1/2 response; at most 5 per call, extra ones are dropped and the rest listed in omitted_step_ids)"},
			"limit":     intp("return cap for the summary stream/search (optional)"),
		}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID json.RawMessage   `json:"intent_id"`
				Q        string            `json:"q"`
				StepIDs  []json.RawMessage `json:"step_ids"`
				Limit    int               `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id is required"), nil
			}
			intentNode, nodeErr := t.ts.GetNodeWithSources(id)
			if nodeErr != nil {
				return actool.Errorf(nodeErr.Error()), nil
			}
			if intentNode == nil || intentNode.Kind != db.KindIntent {
				return actool.Errorf(workerTraceIntentError(id, intentNode)), nil
			}
			// 3. detail drill-down by step ids, thinking excluded by the store.
			if len(a.StepIDs) > 0 {
				// Dedup + drop invalid ids first so garbage/duplicates don't eat into
				// the per-call cap. detail is returned in full (untruncated), so the
				// cap bounds one tool result; over the cap we serve the first N and
				// tell the model exactly which ids were deferred, instead of erroring
				// and forcing it to re-plan the call.
				const maxStepIDs = 5
				var ids []int64
				seen := make(map[int64]bool)
				for _, raw := range a.StepIDs {
					if v := pid(raw); v > 0 && !seen[v] {
						seen[v] = true
						ids = append(ids, v)
					}
				}
				var omitted []int64
				if len(ids) > maxStepIDs {
					omitted = append(omitted, ids[maxStepIDs:]...)
					ids = ids[:maxStepIDs]
				}
				acts, err := t.ts.ActivityByIDsWithSources(ids)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				steps := make([]map[string]any, 0, len(acts))
				for i := range acts {
					if acts[i].NodeID == nil || *acts[i].NodeID != id || acts[i].Inherited != intentNode.Inherited ||
						(acts[i].Inherited && acts[i].SourceTaskID != intentNode.SourceTaskID) {
						continue
					}
					step := map[string]any{
						"step_id": acts[i].ID, "kind": acts[i].Kind, "tool": acts[i].Tool,
						"is_error": acts[i].IsError, "detail": acts[i].Detail,
					}
					if acts[i].Inherited {
						inheritedMap(step, acts[i].SourceTaskID)
					}
					steps = append(steps, step)
				}
				result := map[string]any{"intent_id": id, "steps": steps, "returned_step_ids": ids}
				if len(omitted) > 0 {
					// returned_step_ids/omitted_step_ids let the model decide programmatically
					// whether another call is worth it; the notice states the same in prose.
					result["omitted_step_ids"] = omitted
					result["notice"] = fmt.Sprintf(
						"At most %d steps of full content per call; this time the first %d were returned (%v) and %d were not taken (%v). "+
							"If that is enough to pin it down, there is no need to fetch the remaining steps; if you must continue, call again with those step_ids.",
						maxStepIDs, len(ids), ids, len(omitted), omitted)
				}
				if intentNode.Inherited {
					inheritedMap(result, intentNode.SourceTaskID)
				}
				return jsonResult(result)
			}
			// ①/② summary stream, optionally keyword-filtered; 100-char summaries.
			var acts []db.Activity
			var err error
			if strings.TrimSpace(a.Q) != "" {
				acts, err = t.ts.ActivityTraceSearchWithSources(id, a.Q, a.Limit)
			} else {
				acts, err = t.ts.ActivityTraceWithSources(id, a.Limit)
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			result := map[string]any{"intent_id": id, "steps": traceSteps(acts)}
			if intentNode.Inherited {
				inheritedMap(result, intentNode.SourceTaskID)
			}
			return jsonResult(result)
		})
}

// searchAllWorkerTraces keyword-searches EVERY work's process in this task — for
// finding what a worker saw but never wrote back as a fact. Returns only matching
// summaries (≤100 chars), each tagged with its intent_id for follow-up drill-down.
func (t *ToolSet) searchAllWorkerTraces() actool.CoreTool {
	return t.readExpTool("search_all_worker_traces",
		"[Usually not recommended, since most of the information is already provided in the system] Search by keyword (q) in [the execution process of other works in this task] - use it to recover something a worker saw but never wrote into a fact (some path/token/error etc.)."+
			"Steps from your own intent are excluded automatically (they are already in your context)."+
			"Only summaries of matching steps are returned (summary ≤ 100 chars), each with its intent_id; from there use get_worker_trace(intent_id, step_ids=[...]) to fetch the full content.",
		obj(map[string]any{
			"q":     str("keyword (searched in the summaries + full output of all work steps)"),
			"limit": intp("return cap, default 100 (optional)"),
		}, "q"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Q     string `json:"q"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Q) == "" {
				return actool.Errorf("q is required"), nil
			}
			// Exclude the steps of the caller's own intent (a worker's own trace is already in its context).
			acts, err := t.ts.ActivityTraceSearchAllWithSources(t.ownerNode, a.Q, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			hits := make([]map[string]any, 0, len(acts))
			for i := range acts {
				var intent int64
				if acts[i].NodeID != nil {
					intent = *acts[i].NodeID
				}
				hit := map[string]any{
					"intent_id": intent, "step_id": acts[i].ID, "worker": acts[i].Worker,
					"kind": acts[i].Kind, "tool": acts[i].Tool, "is_error": acts[i].IsError,
					"summary": firstLine(acts[i].Summary, 100),
				}
				if acts[i].Inherited {
					inheritedMap(hit, acts[i].SourceTaskID)
				}
				hits = append(hits, hit)
			}
			return jsonResult(map[string]any{"query": a.Q, "hits": hits})
		})
}

// listWorkerTraces gives a worker (which has no graph_overview and can't see the
// intent graph) a lightweight index of the works in this task — intent_id +
// one-line summary + state — so it can DISCOVER which works to inspect via
// get_worker_trace. Without this a worker only knows intent_ids that come back
// from search_all_worker_traces hits. Excludes still-open intents (not yet run →
// no process to inspect).
func (t *ToolSet) listWorkerTraces() actool.CoreTool {
	return t.readExpTool("list_worker_traces",
		"[Usually not recommended, since most of the information is already provided in the system] List an index of the [works (intents) that have already run] in this task: intent_id + one-line direction (summary) + state."+
			"You (the worker) cannot see the exploration graph, so use this to find which works are worth reviewing - then use get_worker_trace(intent_id) for their steps and get_worker_trace(intent_id, step_ids=[...]) for details."+
			"Only executed ones are listed (running/done/exhausted/blocked/stopped), not the open ones that have not run yet. Note: your task boundary is still the intent you claimed; looking at other works is only to reuse observations and avoid duplicated effort.",
		obj(map[string]any{
			"q":     str("filter by summary keyword (optional)"),
			"limit": intp("return cap, default 50 (optional)"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Q     string `json:"q"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			limit := a.Limit
			if limit <= 0 {
				limit = 50
			}
			all, err := t.ts.ListByKindWithSources(db.KindIntent, 500)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			q := strings.ToLower(strings.TrimSpace(a.Q))
			out := make([]map[string]any, 0, limit)
			for _, n := range all {
				if n.Inherited && n.State == "running" {
					continue
				}
				switch n.State {
				case "running", "done", "exhausted", "blocked", "stopped": // has run → has a process
				default:
					continue
				}
				var p map[string]any
				_ = json.Unmarshal(n.Payload, &p)
				summary, _ := p["summary"].(string)
				if q != "" && !strings.Contains(strings.ToLower(summary), q) {
					continue
				}
				item := map[string]any{"intent_id": n.ID, "summary": summary, "state": n.State}
				if n.Inherited {
					inheritedMap(item, n.SourceTaskID)
				}
				out = append(out, item)
				if len(out) >= limit {
					break
				}
			}
			return jsonResult(map[string]any{"works": out})
		})
}

// PlannerTools is the read + intent-generation + goal-judgement tool set.
func (t *ToolSet) PlannerTools() []actool.CoreTool {
	tools := []actool.CoreTool{
		t.graphOverview(), t.listFindings(), t.listFacts(), t.nodeDetail(),
		// close explored surfaces so planning stops drifting into them.
		t.setSurfaceVerdict(),
		// honeypot scoring: before spending a round on a suspicious quiet host.
		t.honeypotCheck(),
		// test-account plan/lease decisions belong to the planner as well.
		t.obsidraTestAccount(),
		// cold-digest §6.1: restore folded cold nodes (digest body → members → detail).
		t.expandDigest(),
		t.getWorkerOutput(), t.getWorkerTrace(), t.searchAllWorkerTraces(), t.listGoals(), t.addIntent(), t.proveGoal(), t.goalMet(),
		t.killWorkTool(), t.steerWorkTool(),
		// report_finding: when the Planner itself has confirmed a vulnerability while reading the situation, it can register it directly (same tool as worker).
		t.addFinding(),
		// list_companies: list companies + scope + asset count (for company_id / understanding the attribution scope).
		t.listCompanies(),
		// list_assets: search the whole asset store by DSL when planning (complementing list_untested_assets' "untested in scope" view
		// with the ability to query the entire store by domain/fingerprint/port/status code etc.).
		t.listAssets(),
		// add_company_scope: when planning, bring domains/IPs/CIDRs/ICP filings/keywords into a company's asset scope (matching assets are claimed automatically).
		t.addCompanyScope(),
		// add_task_scope: actively bring a whole root domain/company/subdomain/IP into this task's test scope (the coverage denominator).
		t.addTaskScope(),
		// list_untested_assets: look up untested assets in this task's scope on demand (type + paging) and decide whether to test more.
		t.listUntestedAssets(),
		// canonical surface & hypothesis ledger (v41): structured route/input denominator and durable leads.
		t.canonicalSurfaceMatrix(), t.proposeHypothesis(), t.upsertHypothesis(),
		// bug-bounty coverage worklist + untested authorization-matrix backlog (deterministic reads):
		// the planner dispatches uncovered cells instead of relying on recall.
		t.coverageWorklist(), t.authzSweepPlan(),
		// canonical class matrix + closeout audit: pending classes, follow-ups, gaps.
		t.coverageMatrixTool(), t.coverageAuditTool(),
		t.FrontierStatusTool(), t.RecordFrontierOutcomeTool(),
		// unified research thread index (read model over existing ledgers).
		t.threadIndex(), t.threadDetail(),
		// program/app-family memory carried across runs (never hostname-keyed).
		t.appMemory(),
		// threat-model + assumption ledgers: the target model (actors, assets, boundaries,
		// flows, trigger conditions) and explicit beliefs that stay needs_source
		// instead of being killed on a failed guess.
		t.threatModelLedger(), t.recordThreatModel(), t.assumptionLedger(), t.recordAssumption(),
		// surface -> threat model -> finding graph: addressable entries, STRIDE
		// threats, mandatory coverage notes and links.
		t.upsertSurfaceEntryTool(), t.listSurfaceTool(), t.getSurfaceEntryTool(), t.setCoverageTool(),
		t.linkSurfaceEntryTool(), t.upsertThreatTool(), t.listThreatsTool(), t.setThreatStatusTool(),
		t.reviewerFeedbackTool(),
		// capability ledger (#613): the chain state a goal-proof can rest on.
		t.recordCapability(),
		t.knowledgeLookup(),
	}
	if !t.coverageDisabled {
		tools = append(tools, t.recordCoverage(), t.markClassesInapplicable())
	}
	// Cross-task memory, evidence-gated expiring learnings, and out-of-band proof.
	tools = append(tools, t.huntMemoryTools()...)
	tools = append(tools, t.kbTools()...)
	tools = append(tools, t.legislationTools()...)
	tools = append(tools, t.targetLearningTools()...)
	return append(tools, t.oobTools()...)
}
