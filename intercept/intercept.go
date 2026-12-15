// Package intercept implements the user-configurable tool-call interception layer.
// Rules are loaded from the database, cached in memory, and evaluated in priority
// order (highest first) on every PreToolUse event. Three actions are supported:
//
//   - allow: immediately permits the call, skipping lower-priority rules.
//   - deny:  blocks the call and returns a message to the model.
//   - ask:   blocks the call, creates an intercept_pending record, writes an
//     activity to the active conversation, then waits for the user to approve or
//     deny via the /api/intercept/pending/{id}/decide endpoint.
//
// The timeout behaviour is configurable at runtime via SetTimeoutConfig.
package intercept

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"obsidra/runctx"
	"time"

	"obsidra/db"
)

// ctxKey is the unexported context key type to avoid collisions.
type ctxKey int

// ConvIDKey stores the active conversation ID in a context.Context so the
// interceptor can associate "ask" pending records with the right conversation.
const ConvIDKey ctxKey = 0

// WithConvID returns a child context carrying convID.
func WithConvID(ctx context.Context, convID int64) context.Context {
	return context.WithValue(ctx, ConvIDKey, convID)
}

// ConvIDFromContext extracts the conversation ID (0 if absent).
func ConvIDFromContext(ctx context.Context) int64 {
	v, _ := ctx.Value(ConvIDKey).(int64)
	return v
}

// taskCtxKey is a separate unexported key type for task context values.
type taskCtxKey int

const (
	taskInfoCtxKey taskCtxKey = 1
	taskEmitCtxKey taskCtxKey = 2
)

type taskCtxInfo struct{ taskID, agentName string }

// WithTaskContext injects task metadata and an emit function into ctx so that
// HandleAsk can tag pending records and write intercept_request activities to
// the task's exploration stream (making them appear inline in session transcripts).
func WithTaskContext(ctx context.Context, taskID, agentName string, emit func(db.Activity)) context.Context {
	ctx = context.WithValue(ctx, taskInfoCtxKey, taskCtxInfo{taskID, agentName})
	if emit != nil {
		ctx = context.WithValue(ctx, taskEmitCtxKey, emit)
	}
	return ctx
}

func taskInfoFromCtx(ctx context.Context) (taskID, agentName string) {
	if v, ok := ctx.Value(taskInfoCtxKey).(taskCtxInfo); ok {
		return v.taskID, v.agentName
	}
	return "", ""
}

// TaskContextFromContext exposes the task attribution a run context carries
// (the task reference and the agent name injected by WithTaskContext), so
// approval surfaces outside this package can attribute their pending rows
// honestly. Both values are empty when the context carries none.
func TaskContextFromContext(ctx context.Context) (taskID, agentName string) {
	return taskInfoFromCtx(ctx)
}

func taskEmitFromCtx(ctx context.Context) func(db.Activity) {
	f, _ := ctx.Value(taskEmitCtxKey).(func(db.Activity))
	return f
}

// compiledRule is an InterceptRule with the regex pre-compiled (nil for string rules).
type compiledRule struct {
	db.InterceptRule
	re *regexp.Regexp
}

// pendingManager tracks in-flight "ask" requests via per-request channels.
type pendingManager struct {
	mu sync.Mutex
	ch map[int64]chan bool
}

func newPendingManager() *pendingManager { return &pendingManager{ch: map[int64]chan bool{}} }

func (p *pendingManager) add(id int64) chan bool {
	ch := make(chan bool, 1)
	p.mu.Lock()
	p.ch[id] = ch
	p.mu.Unlock()
	return ch
}

func (p *pendingManager) resolve(id int64, allowed bool) {
	p.mu.Lock()
	ch, ok := p.ch[id]
	delete(p.ch, id)
	p.mu.Unlock()
	if ok {
		ch <- allowed
	}
}

func (p *pendingManager) remove(id int64) {
	p.mu.Lock()
	delete(p.ch, id)
	p.mu.Unlock()
}

// Ask-fatigue guard. An agent that gets denied, or whose ask nobody answers, can
// re-ask for the exact same call immediately and without limit; that both floods
// the approvals queue and gives a reviewer more chances to click through
// something already refused. The guard counts asks per (agent, tool, input) and
// refuses everything past the limit. It is scoped to the exact triple, so
// genuinely different calls are never throttled.
const (
	askFatigueWindow        = 10 * time.Minute
	maxAsksPerFatigueWindow = 5
	askFatigueMaxTracked    = 1000 // memory bound under a sustained flood
	reasonApprovalFatigue   = "the same approval request was repeated; auto-denied by the approval fatigue policy"
)

type fatigueGuard struct {
	mu      sync.Mutex
	entries map[string]*fatigueEntry
}

type fatigueEntry struct {
	count     int
	windowEnd time.Time
}

func newFatigueGuard() *fatigueGuard {
	return &fatigueGuard{entries: map[string]*fatigueEntry{}}
}

// exceeded counts one ask for key and reports whether it is over the limit.
func (f *fatigueGuard) exceeded(key string) bool {
	now := time.Now()
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.entries[key]
	if !ok || now.After(e.windowEnd) {
		e = &fatigueEntry{windowEnd: now.Add(askFatigueWindow)}
		f.entries[key] = e
	}
	e.count++
	over := e.count > maxAsksPerFatigueWindow
	if len(f.entries) > askFatigueMaxTracked {
		for k, v := range f.entries {
			if now.After(v.windowEnd) {
				delete(f.entries, k)
			}
		}
	}
	return over
}

// effectiveAskTimeout resolves the window actually applied to an ask decision:
// the rule's own when it carries one, otherwise the bound above.
func effectiveAskTimeout(dec Decision) (secs int, action string) {
	if !dec.TimeoutEnabled {
		return defaultAskTimeoutSeconds, defaultAskTimeoutAction
	}
	secs = dec.TimeoutSeconds
	if secs <= 0 {
		secs = defaultAskTimeoutLegacySeconds
	}
	action = dec.TimeoutAction
	if action == "" {
		action = "deny"
	}
	return secs, action
}

// Reviewer runs the LLM fallback judge for one tool call and returns its verdict
// as a Decision (Action ∈ allow|ask|deny; empty Action means the reply could not
// be parsed). It is injected by the server layer so the intercept package stays
// free of any llm dependency. profileID == 0 means "use the active/default profile".
type Reviewer func(ctx context.Context, profileID int64, prompt string, input ReviewInput) (Decision, error)

// Interceptor loads intercept rules from the database and evaluates them on
// tool calls. It is safe for concurrent use.
type Interceptor struct {
	db           *db.DB
	mu           sync.RWMutex
	cached       []compiledRule  // sorted by priority DESC; nil means not loaded yet
	enabledTools map[string]bool // nil means not loaded yet
	pending      *pendingManager
	fatigue      *fatigueGuard
	reviewer     Reviewer // nil = LLM fallback judge not wired
}

// SetReviewer installs the LLM fallback judge callback. Passing nil disables it.
func (i *Interceptor) SetReviewer(r Reviewer) {
	i.mu.Lock()
	i.reviewer = r
	i.mu.Unlock()
}

// defaultEnabledTools is the hard-coded set of tools that enter the intercept
// rule system when no intercept_enabled_tools setting has been saved.
var defaultEnabledTools = []string{
	"Bash", "WebFetch", "web_search",
	"shell_open", "shell_send",
	"Write", "Edit", "MultiEdit",
	// GD-8: host read/search tools are in the mandatory floor — rules written
	// for Read/Grep/LS/Glob were silently inert while they were opt-in only.
	"Read", "Grep", "LS", "Glob",
}

// mandatoryInterceptedTools is the floor: these tools enter rule evaluation no
// matter what intercept_enabled_tools currently holds. The setting is
// hot-editable over the API, so a narrowed or emptied list must not be able to
// drop Bash, Write or Edit out of scrutiny. A compiled constant also holds
// before the setting has loaded and while the database is unreachable.
var mandatoryInterceptedTools = toolNameSet(defaultEnabledTools)

func toolNameSet(names []string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

// New creates an Interceptor backed by d. The rule cache is lazy-loaded on
// first use.
func New(d *db.DB) *Interceptor {
	return &Interceptor{db: d, pending: newPendingManager(), fatigue: newFatigueGuard()}
}

// Invalidate clears the in-memory rule cache and the enabled-tools cache.
// The next call to Match or IsToolEnabled will reload from the database.
// Call this after any CRUD operation on rules or tool config.
func (i *Interceptor) Invalidate() {
	i.mu.Lock()
	i.cached = nil
	i.enabledTools = nil
	i.mu.Unlock()
}

// SetRulesForTest installs rules as the loaded rule set, with the default
// enabled-tools set, so pure Match tests need no database (mirrors the ARTEX
// helper of the same name). Rules are stored in the order given; callers
// pass them priority-DESC. Panics on an uncompilable regex: a test fixture
// with a bad pattern must fail loudly, not silently match nothing.
func (i *Interceptor) SetRulesForTest(rules []db.InterceptRule) {
	out := []compiledRule{}
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		cr := compiledRule{InterceptRule: r}
		if r.MatchType == "regex" {
			re, err := regexp.Compile(r.Pattern)
			if err != nil {
				panic("SetRulesForTest: bad pattern " + r.Pattern + ": " + err.Error())
			}
			cr.re = re
		}
		out = append(out, cr)
	}
	tools := make(map[string]bool, len(defaultEnabledTools))
	for _, n := range defaultEnabledTools {
		tools[n] = true
	}
	i.mu.Lock()
	i.cached, i.enabledTools = out, tools
	i.mu.Unlock()
}

// ValidateInterceptRulePattern reports whether a rule pattern is usable:
// regex patterns must compile, other match types are literal and always pass.
// Rule save paths should call this so a bad regex is rejected at save time;
// loadLocked enforces the same check for rules already stored (GD-7).
func ValidateInterceptRulePattern(matchType, pattern string) error {
	if matchType != "regex" {
		return nil
	}
	_, err := regexp.Compile(pattern)
	return err
}

func (i *Interceptor) loadLocked() error {
	rules, err := i.db.ListInterceptRules()
	if err != nil {
		return err
	}
	var out []compiledRule
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		cr := compiledRule{InterceptRule: r}
		if err := ValidateInterceptRulePattern(r.MatchType, r.Pattern); err != nil {
			// A rule that cannot compile must not be silently skipped: the
			// call it was meant to judge would run ungated. Fail the load
			// loudly; match() turns a load failure into a deny.
			log.Printf("[intercept] invalid regex in intercept rule %q (id %d, pattern %q): %v; refusing to load rules", r.Name, r.ID, r.Pattern, err)
			return fmt.Errorf("invalid regex in intercept rule %q (id %d): %w", r.Name, r.ID, err)
		}
		if r.MatchType == "regex" {
			re, _ := regexp.Compile(r.Pattern) // validated above
			cr.re = re
		}
		out = append(out, cr)
	}
	i.cached = out

	// Load enabled-tools set from settings, falling back to hard-coded defaults.
	val, ok, _ := i.db.GetSetting("intercept_enabled_tools")
	if !ok {
		m := make(map[string]bool, len(defaultEnabledTools))
		for _, n := range defaultEnabledTools {
			m[n] = true
		}
		i.enabledTools = m
	} else {
		var names []string
		if json.Unmarshal([]byte(val), &names) != nil {
			i.enabledTools = map[string]bool{}
		} else {
			m := make(map[string]bool, len(names))
			for _, n := range names {
				m[n] = true
			}
			i.enabledTools = m
		}
	}
	return nil
}

func (i *Interceptor) rules() ([]compiledRule, error) {
	i.mu.RLock()
	if i.cached != nil {
		out := i.cached
		i.mu.RUnlock()
		return out, nil
	}
	i.mu.RUnlock()

	i.mu.Lock()
	defer i.mu.Unlock()
	if i.cached != nil {
		return i.cached, nil
	}
	if err := i.loadLocked(); err != nil {
		return nil, err
	}
	return i.cached, nil
}

// IsToolEnabled returns true if the named tool is in the intercept-enabled set
// (i.e. it should enter the rule-matching path). Uses the same double-check lock
// pattern as rules(). Tools in mandatoryInterceptedTools always read as enabled,
// without consulting the loaded setting at all.
func (i *Interceptor) IsToolEnabled(name string) bool {
	if mandatoryInterceptedTools[name] {
		return true
	}
	i.mu.RLock()
	if i.enabledTools != nil {
		v := i.enabledTools[name]
		i.mu.RUnlock()
		return v
	}
	i.mu.RUnlock()

	i.mu.Lock()
	defer i.mu.Unlock()
	if i.enabledTools == nil {
		if err := i.loadLocked(); err != nil {
			// Unknown configuration must fail closed: treat the tool as
			// intercept-enabled so the guard reaches Match, which denies on
			// the same load failure, instead of skipping scrutiny (GD-7).
			log.Printf("[intercept] failed to load enabled tools: %v; treating %s as intercept-enabled", err, name)
			return true
		}
	}
	return i.enabledTools[name]
}

// GetEnabledTools returns the ordered list of tool names that currently enter
// the intercept rule system: the mandatory floor in its canonical order, then
// any additional tools the operator saved. A stored value that is not a JSON
// array contributes no extra tools; it never removes a mandatory one.
func (i *Interceptor) GetEnabledTools() ([]string, error) {
	val, ok, err := i.db.GetSetting("intercept_enabled_tools")
	if err != nil {
		return nil, err
	}
	var names []string
	if ok {
		if json.Unmarshal([]byte(val), &names) != nil {
			names = nil
		}
	}
	return mergeMandatoryTools(names), nil
}

// mergeMandatoryTools returns the floor tools in defaultEnabledTools order
// followed by any additional saved names, without duplicates. The UI reads this
// list, and it must never hide a tool that is still actually protected.
func mergeMandatoryTools(names []string) []string {
	seen := make(map[string]bool, len(defaultEnabledTools)+len(names))
	out := make([]string, 0, len(defaultEnabledTools)+len(names))
	for _, n := range defaultEnabledTools {
		if seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	for _, n := range names {
		if seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	return out
}

// SetEnabledTools persists the list of tool names that should enter the intercept
// rule system, then invalidates the cache so the next call picks up the new list.
func (i *Interceptor) SetEnabledTools(tools []string) error {
	b, err := json.Marshal(tools)
	if err != nil {
		return err
	}
	if err := i.db.SetSetting("intercept_enabled_tools", string(b)); err != nil {
		return err
	}
	if _, err := i.db.BumpGuardPolicyGlobalRevision(context.Background()); err != nil {
		return err
	}
	i.Invalidate()
	return nil
}

// Decision is the outcome of a successful rule match.
type Decision struct {
	ModelInput       json.RawMessage
	ModelInputDigest string
	ModelFallback    bool
	RuleName         string
	ConfigDigest     string
	ProfileID        int64
	Action           string // "allow" | "deny" | "ask"
	Message          string
	RuleID           int64
	TimeoutEnabled   bool
	TimeoutSeconds   int
	TimeoutAction    string // "deny" | "allow"
	// Sealed task guard policy attribution; zero/empty when no policy snapshot
	// was loaded for this decision (chat/conversation guards).
	PolicyRevision int64
	PolicyDigest   string
}

// --- LLM fallback judge ---

// Judge settings keys (stored in the settings KV table). See docs §3.
const (
	settingJudgeEnabled          = "llm_judge_enabled"
	settingJudgeProfileID        = "llm_judge_profile_id"
	settingJudgePrompt           = "llm_judge_prompt"
	settingJudgeTimeoutSecs      = "llm_judge_timeout_seconds"
	settingJudgeFailAction       = "llm_judge_fail_action"
	settingJudgeAskTimeoutSecs   = "llm_judge_ask_timeout_seconds"
	settingJudgeAskTimeoutAction = "llm_judge_ask_timeout_action"
)

// Judge default values.
const (
	defaultJudgeTimeoutSecs = 15
	// defaultJudgeFailAction is deny: a judge that errors, times out, or
	// answers unparseably must not silently become an ungated allow (GD-7).
	// An operator can still store an explicit allow/ask policy; only the
	// unset/invalid default changed. This applies only when the judge is
	// enabled and wired — with no judge at all, the guard's recorded
	// default-allow fallthrough is unchanged.
	defaultJudgeFailAction       = "deny"
	defaultJudgeAskTimeoutSecs   = 300
	defaultJudgeAskTimeoutAction = "deny"
)

// Ask decisions that carry no window of their own get the judge's ask window.
// A rule saved with TimeoutEnabled=false used to wait forever, which a worker
// with no conversation attached (nobody watching the approvals page) could sit
// in against any time limit. Bounded, the call fails closed instead.
const (
	defaultAskTimeoutSeconds       = defaultJudgeAskTimeoutSecs
	defaultAskTimeoutAction        = defaultJudgeAskTimeoutAction
	defaultAskTimeoutLegacySeconds = 60 // enabled rule, non-positive window
)

// JudgeConfig is the resolved LLM-fallback-judge configuration. Prompt is always
// non-empty (falls back to DefaultJudgePrompt).
type JudgeConfig struct {
	Enabled           bool   `json:"enabled"`
	ProfileID         int64  `json:"profile_id"` // 0 = follow active/default
	Prompt            string `json:"prompt"`
	TimeoutSeconds    int    `json:"timeout_seconds"`
	FailAction        string `json:"fail_action"` // allow|ask|deny
	AskTimeoutSeconds int    `json:"ask_timeout_seconds"`
	AskTimeoutAction  string `json:"ask_timeout_action"` // allow|deny
}

// judgeConfig reads the judge configuration from settings, applying defaults for
// missing/invalid keys. Read fresh on each fallback judgement — the LLM call that
// follows dwarfs a few KV reads, and freshness avoids a cache-invalidation path.
func (i *Interceptor) judgeConfig() JudgeConfig {
	c := JudgeConfig{
		Enabled:           i.db.GetBool(settingJudgeEnabled, false),
		ProfileID:         int64(i.getSettingInt(settingJudgeProfileID, 0)),
		TimeoutSeconds:    i.getSettingInt(settingJudgeTimeoutSecs, defaultJudgeTimeoutSecs),
		FailAction:        i.getSettingChoice(settingJudgeFailAction, defaultJudgeFailAction, "allow", "ask", "deny"),
		AskTimeoutSeconds: i.getSettingInt(settingJudgeAskTimeoutSecs, defaultJudgeAskTimeoutSecs),
		AskTimeoutAction:  i.getSettingChoice(settingJudgeAskTimeoutAction, defaultJudgeAskTimeoutAction, "allow", "deny"),
	}
	// Prompt: stored value if non-empty, else the built-in template.
	if v, ok, _ := i.db.GetSetting(settingJudgePrompt); ok && strings.TrimSpace(v) != "" {
		c.Prompt = v
	} else {
		c.Prompt = DefaultJudgePrompt
	}
	if c.TimeoutSeconds <= 0 {
		c.TimeoutSeconds = defaultJudgeTimeoutSecs
	}
	if c.AskTimeoutSeconds <= 0 {
		c.AskTimeoutSeconds = defaultJudgeAskTimeoutSecs
	}
	return c
}

func (i *Interceptor) getSettingInt(key string, def int) int {
	v, ok, err := i.db.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return def
	}
	return n
}

func (i *Interceptor) getSettingChoice(key, def string, allowed ...string) string {
	v, ok, err := i.db.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	v = strings.TrimSpace(v)
	for _, a := range allowed {
		if v == a {
			return v
		}
	}
	return def
}

// GetJudgeConfig returns the resolved judge configuration for the API/UI. Prompt
// is the effective prompt (built-in template when unset), so the UI can prefill.
func (i *Interceptor) GetJudgeConfig() JudgeConfig { return i.judgeConfig() }

// SetJudgeConfig persists the judge configuration. An empty Prompt clears the
// override (the built-in template is used again).
func (i *Interceptor) SetJudgeConfig(c JudgeConfig) error {
	if err := i.db.SetBool(settingJudgeEnabled, c.Enabled); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeProfileID, strconv.FormatInt(c.ProfileID, 10)); err != nil {
		return err
	}
	// Store the prompt only when it differs from the built-in template, so version
	// updates to DefaultJudgePrompt flow through for users who never customized it.
	promptToStore := ""
	if strings.TrimSpace(c.Prompt) != "" && strings.TrimSpace(c.Prompt) != strings.TrimSpace(DefaultJudgePrompt) {
		promptToStore = c.Prompt
	}
	if err := i.db.SetSetting(settingJudgePrompt, promptToStore); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeTimeoutSecs, strconv.Itoa(c.TimeoutSeconds)); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeFailAction, c.FailAction); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeAskTimeoutSecs, strconv.Itoa(c.AskTimeoutSeconds)); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeAskTimeoutAction, c.AskTimeoutAction); err != nil {
		return err
	}
	if _, err := i.db.BumpGuardPolicyGlobalRevision(context.Background()); err != nil {
		return err
	}
	return nil
}

// Judge runs the LLM fallback judge for a tool call that matched no rule. It
// returns (Decision, true) when the judge produced a terminal verdict, or
// (Decision{}, false) when the fallback is disabled or not wired (caller then
// keeps the current behavior: allow, recorded — that path is unchanged). On
// model error or an unparseable reply it falls back to the configured
// FailAction, which defaults to deny (GD-7). Ask verdicts carry the human-approval
// timeout so the existing HandleAsk consumes them unchanged.
func (i *Interceptor) Judge(ctx context.Context, tool string, arguments json.RawMessage) (Decision, bool) {
	cfg := i.judgeConfig()
	return i.judgeWithConfig(ctx, cfg, tool, arguments)
}

// judgeWithConfig executes the fallback judge with an explicit effective
// configuration. Judge reads live settings; JudgePolicy passes the sealed
// snapshot's config so enforcement cannot drift from the validated policy.
func (i *Interceptor) judgeWithConfig(ctx context.Context, cfg JudgeConfig, tool string, arguments json.RawMessage) (Decision, bool) {
	i.mu.RLock()
	rv := i.reviewer
	i.mu.RUnlock()
	if !cfg.Enabled || rv == nil {
		return Decision{}, false
	}

	cctx := ctx
	if cfg.TimeoutSeconds > 0 {
		var cancel context.CancelFunc
		cctx, cancel = context.WithTimeout(ctx, time.Duration(cfg.TimeoutSeconds)*time.Second)
		defer cancel()
	}

	input, contextErr := BuildReviewInput(cctx, tool, arguments)
	cfg.Prompt = EffectiveJudgePrompt(cfg.Prompt)
	var out Decision
	var err error
	var modelInput []byte
	if contextErr != nil {
		// Invalid current arguments cannot be reviewed faithfully, regardless of
		// the configured model-failure strategy. A human must resolve the input.
		out = Decision{Action: "ask", ModelFallback: true, Message: "review context is incomplete, human confirmation required: " + contextErr.Error()}
	} else {
		modelInput, _ = json.Marshal(input)
		out, err = rv(cctx, cfg.ProfileID, cfg.Prompt, input)
	}
	if err != nil {
		out = Decision{ProfileID: out.ProfileID, ModelFallback: true, Action: cfg.FailAction, Message: "model review failed, applying the failure policy: " + err.Error()}
	}
	switch out.Action {
	case "allow", "ask", "deny":
		// valid verdict
	default:
		out = Decision{ProfileID: out.ProfileID, ModelFallback: true, Action: cfg.FailAction, Message: "model output could not be parsed, applying the failure policy"}
	}
	// A model verdict never carries a rule; keep RuleID 0 (→ NULL) for history.
	out.RuleID = 0
	if len(modelInput) > 0 {
		out.ModelInput = modelInput
		out.ModelInputDigest = digestInput(modelInput)
	}
	if out.ProfileID != 0 {
		cfg.ProfileID = out.ProfileID
	}
	out.ProfileID = cfg.ProfileID
	configJSON, _ := json.Marshal(cfg)
	out.ConfigDigest = digestInput(configJSON)
	if out.Message == "" {
		out.Message = "[model] " + judgeActionLabel(out.Action)
	} else if !strings.HasPrefix(out.Message, "[model]") {
		out.Message = "[model] " + out.Message
	}
	if out.Action == "ask" {
		out.TimeoutEnabled = true
		out.TimeoutSeconds = cfg.AskTimeoutSeconds
		out.TimeoutAction = cfg.AskTimeoutAction
	}
	return out, true
}

func judgeActionLabel(action string) string {
	switch action {
	case "allow":
		return "allowed"
	case "deny":
		return "blocked"
	case "ask":
		return "escalated to human approval"
	default:
		return action
	}
}

// Match evaluates the rule list (priority DESC) against a tool call.
// Returns (Decision, true) for the first matching enabled rule, or
// (Decision{}, false) if no rule matches.
func (i *Interceptor) Match(toolName string, input []byte) (Decision, bool) {
	return i.match("", toolName, input)
}

// MatchInDir is Match with the call's working directory, so a rule written for
// an absolute path also matches a relative path argument that resolves to it.
func (i *Interceptor) MatchInDir(workingDir, toolName string, input []byte) (Decision, bool) {
	return i.match(workingDir, toolName, input)
}

func (i *Interceptor) match(workingDir, toolName string, input []byte) (Decision, bool) {
	rules, err := i.rules()
	if err != nil {
		// Rules could not be loaded (DB error, invalid stored regex): denying
		// is the only honest verdict. Returning no-match here used to let the
		// guard allow the call with no rule ever evaluated (GD-7).
		log.Printf("[intercept] failed to load intercept rules: %v; denying %s by default", err, toolName)
		return Decision{
			Action:  "deny",
			Message: "intercept rules failed to load; denying by default: " + err.Error(),
		}, true
	}
	if len(rules) == 0 {
		return Decision{}, false
	}
	for _, r := range rules {
		if ruleMatches(r, toolName, input, workingDir) {
			msg := r.Message
			if msg == "" {
				msg = defaultMessage(r.Action, r.Name)
			}
			configJSON, _ := json.Marshal(r.InterceptRule)
			return Decision{
				RuleName: r.Name, ConfigDigest: digestInput(configJSON),
				Action:         r.Action,
				Message:        msg,
				RuleID:         r.ID,
				TimeoutEnabled: r.TimeoutEnabled,
				TimeoutSeconds: r.TimeoutSeconds,
				TimeoutAction:  r.TimeoutAction,
			}, true
		}
	}
	return Decision{}, false
}

func ruleMatches(r compiledRule, toolName string, input []byte, workingDir string) bool {
	if r.MatchTarget == "tool_name" {
		if r.MatchType == "regex" {
			return r.re != nil && r.re.MatchString(toolName)
		}
		return strings.Contains(toolName, r.Pattern)
	}
	if r.MatchTarget != "tool_input" {
		return false
	}
	// Match the raw bytes first (the common case), then the JSON-decoded form.
	// A rule written for "read" never fires on the raw bytes of "r\u0065ad",
	// because the escape sequence, not the character, is what those bytes
	// contain; decoding resolves it. Deliberately no other normalization: a
	// rule that matches an unsuspicious string must not start matching because
	// of an unrelated decoding step.
	raw, decoded := string(input), decodedToolInput(input)
	subjects := []string{raw, decoded,
		resolvedPathForm(raw, workingDir), resolvedPathForm(decoded, workingDir)}
	for _, subject := range subjects {
		if subject == "" {
			continue
		}
		if r.MatchType == "regex" {
			if r.re != nil && r.re.MatchString(subject) {
				return true
			}
			continue
		}
		if strings.Contains(subject, r.Pattern) {
			return true
		}
	}
	return false
}

// pathArgRe finds absolute, dot-relative, ~/-rooted and $VAR-rooted path
// arguments inside a command or JSON string (GD-24), including after a `<`
// redirection. Deliberately narrow, so URLs (scheme://...) and ordinary words
// are left alone.
var pathArgRe = regexp.MustCompile(`(?:^|[\s"'=(,<])((?:\.{1,2}/|~/|/|\$[A-Za-z_][A-Za-z0-9_]*(?:/[^\s"'|;&(){}<>,]*)?|\$\{[^}]+\}(?:/[^\s"'|;&(){}<>,]*)?)[^\s"'|;&(){}<>,]*)`)

// expandPathToken expands a leading ~/ (per-user home only; ~user is left
// alone) and $VAR/${VAR} via the process environment (GD-24). The intercept
// match path carries no request-scoped env map, so os env is the source —
// the same env the agent's shell would expand with.
func expandPathToken(token string) string {
	if token == "~" || strings.HasPrefix(token, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return home + token[1:]
		}
		return token
	}
	if strings.HasPrefix(token, "$") {
		return os.ExpandEnv(token)
	}
	return token
}

// ResolvedPathForm is resolvedPathForm exported for the guard's deterministic
// Bash protected-path scan (GD-13), which needs the same expansion.
func ResolvedPathForm(s, workingDir string) string { return resolvedPathForm(s, workingDir) }

// resolvedPathForm returns s with every absolute or dot-relative path argument
// cleaned against workingDir, or "" when nothing changed (so the caller does not
// test the same subject twice). A rule written for "/app/jwt.key" cannot see
// that string in "cat ../../jwt.key"; the resolved form is what makes it visible.
// This is a text-level heuristic for rule matching, not a filesystem jail.
func resolvedPathForm(s, workingDir string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	last := 0
	changed := false
	for _, m := range pathArgRe.FindAllStringSubmatchIndex(s, -1) {
		start, end := m[2], m[3]
		token := s[start:end]
		resolved := expandPathToken(token)
		if filepath.IsAbs(resolved) {
			// ~/$VAR expansions and absolute paths: clean only.
		} else if workingDir != "" {
			resolved = filepath.Join(workingDir, resolved)
		} else {
			continue
		}
		resolved = filepath.Clean(resolved)
		if resolved == token {
			continue
		}
		b.WriteString(s[last:start])
		b.WriteString(resolved)
		last = end
		changed = true
	}
	if !changed {
		return ""
	}
	b.WriteString(s[last:])
	return b.String()
}

// decodedToolInput returns the input with JSON string escapes resolved, or ""
// when the input does not parse as JSON (the caller then keeps the raw-bytes
// match only).
func decodedToolInput(input []byte) string {
	var v any
	if err := json.Unmarshal(input, &v); err != nil {
		return ""
	}
	out, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(out)
}

func defaultMessage(action, name string) string {
	switch action {
	case "deny":
		return "intercept rule [" + name + "] forbids executing this tool"
	case "ask":
		return "intercept rule [" + name + "] requires user approval, please wait"
	default:
		return ""
	}
}

// msgDefaultAllow documents why a call fell through with no rule or judge
// decision at all; see DefaultAllowDecision.
const msgDefaultAllow = "no intercept rule matched and no LLM judge verdict was available; allowed by default"

// DefaultAllowReason is the reason recorded for a call that ran with no rule and
// no judge behind it. It is exported so callers and tests can identify the
// default-allow rows among the real decisions.
func DefaultAllowReason() string { return msgDefaultAllow }

// DefaultAllowDecision is the Decision for a call that matched no rule and got
// no judge verdict, i.e. the case that used to leave no persisted trace. The
// guard logs it through the same path as an explicit allow so that "this call
// ran with no scrutiny" is itself visible in the history and the audit chain.
func DefaultAllowDecision() Decision {
	return Decision{
		Action:  "allow",
		Message: msgDefaultAllow,
	}
}

// Log records an allow/deny rule or model decision into intercept_pending as an ALREADY-decided
// row (status = "allowed" | "denied"), for observability. Unlike HandleAsk it does NOT
// block and needs no user action — it makes explicit review decisions visible on the history
// page (GET /api/intercept/history) and the task's intercept list. Best-effort: a DB
// error is swallowed so logging never changes the tool call's outcome. The pending list
// (status='pending') is unaffected, so it still shows only asks awaiting a decision.
func (i *Interceptor) Log(ctx context.Context, convID int64, dec Decision, toolName string, input []byte, status string) {
	taskID, agentName := taskInfoFromCtx(ctx)
	audit := auditFor(ctx, dec, input, status)
	id, err := i.db.CreateDecidedIntercept(dec.RuleID, convID, taskID, agentName, toolName, input, status, dec.Message, audit)
	if err == nil {
		i.bindResult(ctx, id, audit)
	}
}

// HandleAsk creates a pending approval record and blocks until the user decides
// (via /api/intercept/pending/{id}/decide) or the per-rule timeout elapses.
// Returns true if the user approved.
//
// convID == 0 means no active conversation (background pentest task). The
// pending record is still created (conversation_id = NULL) so the approvals
// page shows it and the sidebar badge lights up. The worker thread blocks just
// like in a chat session — the user must visit the approvals page to unblock it.
func (i *Interceptor) HandleAsk(ctx context.Context, convID int64, dec Decision, toolName string, input []byte) bool {
	ruleID := dec.RuleID
	taskID, agentName := taskInfoFromCtx(ctx)
	taskEmit := taskEmitFromCtx(ctx)

	// Fatigue check runs before any pending row exists: a repeated ask that
	// trips the guard must never reach the approvals page or wake a reviewer.
	if agentName != "" {
		key := agentName + "|" + toolName + "|" + digestInput(input)
		if i.fatigue.exceeded(key) {
			denied := dec
			denied.Message = reasonApprovalFatigue
			i.Log(ctx, convID, denied, toolName, input, "denied")
			return false
		}
	}

	audit := auditFor(ctx, dec, input, "pending")
	// FE-3: structured session linkage so approval clients never regex-parse
	// agent_name/summary text to find the owning session.
	if ri := runctx.From(ctx); ri.IntentID > 0 {
		audit.IntentID = ri.IntentID
		audit.SessionKey = fmt.Sprintf("intent:%d", ri.IntentID)
	} else if convID != 0 {
		audit.SessionKey = fmt.Sprintf("main:%d", convID)
	} else if taskID != "" {
		audit.SessionKey = "plan"
	}
	pendingID, err := i.db.CreateInterceptPending(ruleID, convID, taskID, agentName, toolName, input, dec.Message, audit)
	if err != nil {
		return false
	}

	i.bindResult(ctx, pendingID, audit)
	ch := i.pending.add(pendingID)
	defer i.pending.remove(pendingID)
	// Polling clients can decide after INSERT commits but before the channel is
	// registered. Re-read after registration so that decision cannot be lost;
	// later decisions will be delivered through ch.
	if saved, err := i.db.GetInterceptDetail(pendingID); err == nil && saved != nil && saved.Status != "pending" {
		return saved.Status == "allowed" || (saved.Audit != nil && saved.Audit.EffectiveAction == "allow")
	}

	detailMap := map[string]any{
		"pending_id": pendingID,
		"tool":       toolName,
		"input":      json.RawMessage(input),
	}
	if audit.IntentID > 0 {
		detailMap["intent_id"] = audit.IntentID
	}
	if audit.SessionKey != "" {
		detailMap["session_key"] = audit.SessionKey
	}
	detail, _ := json.Marshal(detailMap)
	activity := db.Activity{
		Kind:    "intercept_request",
		Summary: fmt.Sprintf("tool %s requests approval (#%d)", toolName, pendingID),
		Detail:  string(detail),
	}

	if convID != 0 {
		// Chat session: write inline card to the conversation stream.
		_, _ = i.db.AppendConvActivity(convID, activity)
	} else if taskEmit != nil {
		// Task worker: emit to the exploration activity stream so it appears
		// inline in the session transcript (the emit fn stamps NodeID + Worker).
		taskEmit(activity)
	}

	// Every ask is bounded now: a decision that carries no window of its own gets
	// defaultAskTimeoutSeconds/defaultAskTimeoutAction, so an unanswered request
	// fails closed instead of holding a worker forever.
	secs, timeoutAction := effectiveAskTimeout(dec)
	timer := time.NewTimer(time.Duration(secs) * time.Second)
	defer timer.Stop()
	select {
	case allowed := <-ch:
		return allowed
	case <-timer.C:
		allowed := timeoutAction == "allow"
		action := "deny"
		if allowed {
			action = "allow"
		}
		resolved, err := i.db.ResolveIntercept(pendingID, "timeout", action, "approval timed out, applying the timeout policy")
		if err != nil {
			return false
		}
		if !resolved {
			detail, err := i.db.GetInterceptDetail(pendingID)
			return err == nil && detail != nil && (detail.Status == "allowed" || (detail.Audit != nil && detail.Audit.EffectiveAction == "allow"))
		}
		return allowed
	case <-ctx.Done():
		_, _ = i.db.ResolveIntercept(pendingID, "denied", "deny", "work cancelled")
		_ = i.db.CompleteIntercept(pendingID, audit.RunID, audit.ToolUseID, "not_executed", "work cancelled before execution", false)
		return false
	}
}

var ErrAlreadyDecided = errors.New("approval already handled or does not exist, refresh the record")

// Decide resolves a pending request. Called by the HTTP decide endpoint.
func (i *Interceptor) Decide(pendingID int64, allowed bool) error {
	return i.DecideWithReason(pendingID, allowed, "")
}

// DecideWithReason resolves a pending request, recording an optional operator
// note as the audit decision_reason (via ResolveIntercept's reason patch).
// Used by operator_otp approvals, where the note IS the supplied OTP code.
func (i *Interceptor) DecideWithReason(pendingID int64, allowed bool, note string) error {
	status := "denied"
	if allowed {
		status = "allowed"
	}
	action, reason := "deny", "denied by a human"
	if allowed {
		action, reason = "allow", "allowed by a human"
	}
	if strings.TrimSpace(note) != "" {
		reason = strings.TrimSpace(note)
	}
	resolved, err := i.db.ResolveIntercept(pendingID, status, action, reason)
	if err != nil {
		return err
	}
	if !resolved {
		return ErrAlreadyDecided
	}
	i.pending.resolve(pendingID, allowed)
	return nil
}
