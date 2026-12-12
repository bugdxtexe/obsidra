package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"obsidra-sdk/llm"
	"obsidra-sdk/transcript"
	"obsidra/agent"
	"obsidra/db"
	"obsidra/llmpool"
	"obsidra/llmrec"
)

type taskAgentBundle struct {
	runtime        *taskLLMRuntime // goal decomposition runtime
	plannerRuntime *taskLLMRuntime
	workerRuntime  *taskLLMRuntime
	mainRuntime    *taskLLMRuntime
	pl             *agent.Planner
	wk             *agent.Worker
	main           *agent.MainAgent
}

type llmAuditProfile struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Format string `json:"format"`
	Model  string `json:"model"`
}

type llmTransitionAudit struct {
	Mode     string           `json:"mode"` // automatic | manual | exhausted
	Reason   string           `json:"reason"`
	Previous *llmAuditProfile `json:"previous,omitempty"`
	Next     *llmAuditProfile `json:"next,omitempty"`
}

type llmActivityMetadata struct {
	LLMTransition llmTransitionAudit `json:"llm_transition"`
}

type taskLLMRuntime struct {
	s        *Server
	taskID   string
	agentKey string
}

type taskLLMError struct {
	taskID         string
	chainExhausted bool
	cause          error
}

func (e *taskLLMError) Error() string {
	if e.chainExhausted {
		return fmt.Sprintf("task %s LLM profile chain exhausted: %v", e.taskID, e.cause)
	}
	return e.cause.Error()
}

func (e *taskLLMError) Unwrap() error { return e.cause }

func isTaskLLMRuntimeError(err error) bool {
	var target *taskLLMError
	return errors.As(err, &target)
}

func isTaskLLMChainExhausted(err error) bool {
	var target *taskLLMError
	return errors.As(err, &target) && target.chainExhausted
}

// isQuotaExhaustedError is intentionally strict. A generic 429, auth error,
// network failure, or 5xx does not rotate providers; the response must explicitly
// identify quota, credits, billing balance, or payment exhaustion.
func isQuotaExhaustedError(err error) bool {
	return err != nil && agent.IsQuotaExhaustedMessage(err.Error())
}

type taskLLMSelection struct {
	task      *Task
	profileID int64
	revision  int64
	provider  llm.Provider
	// retry holds the retry parameters resolved from the profile selected for this call (profile override -> global policy -> built-in default).
	// Same-provider safety-window retries follow it, so switching profiles switches the whole retry cadence.
	retry agent.RetryConfig
}

type taskLLMStreamHooks struct {
	current    func() (taskLLMSelection, error)
	exhaust    func(taskLLMSelection, error) (db.TaskLLMTransition, error)
	transition func(taskLLMSelection, db.TaskLLMTransition, error)
}

// current resolves the provider this role runs on, by precedence:
// Agent binding -> task LLM profile chain -> global/environment config.
// The binding wins over the task chain: once a role is explicitly assigned a model it keeps running on that model; only when the binding is
// missing or fails to build does it fall back to the task chain, and when that chain is empty, to the global config.
// The returned profile id is non-zero only on the task-chain path -- streamTaskLLM uses that to decide whether a quota error
// should advance the task's failover state (the binding/global path does not touch task-chain state and keeps the existing semantics).
// selectPreferredTaskProfile picks the best non-exhausted profile in a task's
// multi-profile chain for a context preference (fast for scouts/subprobes,
// alt_vendor for cross-vendor second opinions), falling back to activeID.
func selectPreferredTaskProfile(activeID int64, chain []int64, exhausted map[int64]bool, modelOf func(int64) string, pref llmpool.Preference) int64 {
	if pref == llmpool.PreferenceDefault || len(chain) <= 1 || modelOf == nil {
		return activeID
	}
	switch pref {
	case llmpool.PreferenceFast:
		for _, id := range chain {
			if exhausted[id] {
				continue
			}
			if llmpool.IsFastModel(modelOf(id)) {
				return id
			}
		}
	case llmpool.PreferenceAltVendor:
		activeFam := llmpool.ModelFamily(modelOf(activeID))
		for _, id := range chain {
			if id == activeID || exhausted[id] {
				continue
			}
			if m := modelOf(id); m != "" && llmpool.ModelFamily(m) != activeFam {
				return id
			}
		}
	}
	return activeID
}

func (r *taskLLMRuntime) current() (taskLLMSelection, error) {
	return r.currentForContext(context.Background())
}

func (r *taskLLMRuntime) currentForContext(ctx context.Context) (taskLLMSelection, error) {
	taskNum, err := parseTaskID(r.taskID)
	if err != nil {
		return taskLLMSelection{}, err
	}
	pt, err := r.s.m.pg.GetTask(taskNum)
	if err != nil {
		return taskLLMSelection{}, err
	}
	if pt == nil {
		return taskLLMSelection{}, fmt.Errorf("task %s not found", r.taskID)
	}
	r.s.syncTaskLLMState(pt)
	t, _ := r.s.m.Task(r.taskID)
	sel := taskLLMSelection{task: t, revision: pt.LLMChainRevision}
	if prov, cfg, ok := r.s.agentBindingProvider(r.agentKey); ok {
		sel.provider, sel.retry = prov, cfg.Retry
		return sel, nil
	}
	if len(pt.LLMProfileIDs) > 0 {
		if pt.ActiveLLMProfileID == nil {
			return sel, &taskLLMError{taskID: r.taskID, chainExhausted: true, cause: errors.New("all selected profiles are quota exhausted")}
		}
		pickedID := *pt.ActiveLLMProfileID
		if pref := llmpool.PreferenceFrom(ctx); pref != llmpool.PreferenceDefault && len(pt.LLMProfileIDs) > 1 {
			exhausted := map[int64]bool{}
			for _, id := range pt.LLMProfileIDs {
				if id == pickedID {
					break // profiles earlier in the ordered chain were already exhausted
				}
				exhausted[id] = true
			}
			if r.s.llmHealth != nil {
				for _, id := range pt.LLMProfileIDs {
					if r.s.llmHealth.IsOpen(id) {
						exhausted[id] = true
					}
				}
			}
			pickedID = selectPreferredTaskProfile(pickedID, pt.LLMProfileIDs, exhausted, func(id int64) string {
				if _, cfg, ok := r.s.providerForProfile(id); ok {
					return cfg.Model
				}
				return ""
			}, pref)
		}
		sel.profileID = pickedID
		prov, cfg, ok := r.s.providerForProfile(sel.profileID)
		if !ok {
			return sel, fmt.Errorf("LLM profile #%d is missing or invalid", sel.profileID)
		}
		sel.provider, sel.retry = prov, cfg.Retry
		return sel, nil
	}
	prov, cfg, ok := r.s.globalProvider()
	if !ok {
		return sel, fmt.Errorf("task %s has no available fallback LLM provider", r.taskID)
	}
	sel.provider, sel.retry = prov, cfg.Retry
	return sel, nil
}

// activeCfg resolves the task's currently-active LLM config, mirroring current()'s
// source precedence (agent binding → active chain profile → global). Read-only and
// best-effort: ok=false when nothing resolves, leaving the per-setting fallback to
// the caller. If failover switches profiles, the change takes effect on the next
// agent run (a fresh Session is built per run in captureRun).
func (r *taskLLMRuntime) activeCfg() (agent.Config, bool) {
	taskNum, err := parseTaskID(r.taskID)
	if err != nil {
		return agent.Config{}, false
	}
	pt, err := r.s.m.pg.GetTask(taskNum)
	if err != nil || pt == nil {
		return agent.Config{}, false
	}
	if _, cfg, ok := r.s.agentBindingProvider(r.agentKey); ok {
		return cfg, true
	}
	if len(pt.LLMProfileIDs) > 0 && pt.ActiveLLMProfileID != nil {
		if _, cfg, ok := r.s.providerForProfile(*pt.ActiveLLMProfileID); ok {
			return cfg, true
		}
	}
	if _, cfg, ok := r.s.globalProvider(); ok {
		return cfg, true
	}
	return agent.Config{}, false
}

// nonStreaming reports whether the task's currently-active LLM source is set to
// non-streaming. Unresolvable → streaming (false), the safe default.
func (r *taskLLMRuntime) nonStreaming() bool {
	cfg, ok := r.activeCfg()
	return ok && !cfg.Stream
}

// maxTokens returns the currently-active source's per-reply output cap.
// Unresolvable → 0, i.e. send no cap, matching the pre-setting behaviour.
func (r *taskLLMRuntime) maxTokens() int {
	cfg, _ := r.activeCfg() // zero value 0 when no config could be resolved
	return cfg.MaxTokens
}

func parseTaskID(id string) (int64, error) {
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("invalid task id %q", id)
	}
	return n, nil
}

// streamHooks builds the failover/exhaustion callbacks shared by Stream and
// Complete: how to read the current profile selection, how to mark it quota
// exhausted, and how to emit a failover transition.
func (r *taskLLMRuntime) streamHooks(ctx context.Context) taskLLMStreamHooks {
	return taskLLMStreamHooks{
		current: func() (taskLLMSelection, error) { return r.currentForContext(ctx) },
		exhaust: func(selection taskLLMSelection, cause error) (db.TaskLLMTransition, error) {
			taskNum, _ := parseTaskID(r.taskID)
			transition, err := r.s.m.pg.MarkTaskLLMProfileQuotaExhaustedAtRevision(taskNum, selection.profileID, selection.revision, cause.Error())
			if err != nil {
				return transition, err
			}
			if pt, getErr := r.s.m.pg.GetTask(taskNum); getErr == nil && pt != nil {
				r.s.syncTaskLLMState(pt)
			}
			return transition, nil
		},
		transition: func(selection taskLLMSelection, transition db.TaskLLMTransition, cause error) {
			r.s.emitTaskLLMTransition(selection.task, transition, cause)
		},
	}
}

func (r *taskLLMRuntime) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	ctx = llmrec.WithTaskID(ctx, r.taskID)
	return streamTaskLLM(ctx, r.taskID, req, r.streamHooks(ctx))
}

// Complete is the non-streaming counterpart of Stream. A non-streaming call is
// atomic — it never delivers partial output — so every failure is safe to retry
// on the same provider or fail over to the next profile without risking
// duplicated model output or tool execution (the "committed" bookkeeping the
// streaming path needs is unnecessary here).
func (r *taskLLMRuntime) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	ctx = llmrec.WithTaskID(ctx, r.taskID)
	return completeTaskLLM(ctx, r.taskID, req, r.streamHooks(ctx))
}

func completeTaskLLM(ctx context.Context, taskID string, req llm.CompletionRequest, hooks taskLLMStreamHooks) (llm.Message, string, llm.Usage, error) {
	for {
		selection, err := hooks.current()
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		var (
			msg     llm.Message
			sr      string
			usage   llm.Usage
			callErr error
		)
		// Same-provider safety-window retry: a non-streaming call either succeeds or fails as a whole, with no
		// partially delivered output, so any transient failure can be retried as-is.
		retries, backoffOf := sameProviderRetryPolicy(selection.retry)
		for attempt := 0; ; attempt++ {
			msg, sr, usage, callErr = selection.provider.Complete(ctx, req)
			if callErr != nil && ctx.Err() == nil &&
				attempt < retries && isRetryableStreamError(callErr) {
				backoff := backoffOf(attempt)
				log.Printf("[task-llm] task %s non-streaming call failed, retrying the same provider after %v (%d/%d): %v",
					taskID, backoff, attempt+1, retries, callErr)
				if sleepCtx(ctx, backoff) {
					break // ctx cancelled during backoff -> stop retrying
				}
				continue
			}
			break
		}
		if callErr == nil {
			return msg, sr, usage, nil
		}
		// profileID=0: the explicit chain has been cleared; non-quota error: pass it through. Neither touches the task failover state.
		if selection.profileID == 0 || !isQuotaExhaustedError(callErr) {
			return llm.Message{}, "", llm.Usage{}, callErr
		}
		transition, markErr := hooks.exhaust(selection, callErr)
		if markErr != nil {
			return llm.Message{}, "", llm.Usage{}, fmt.Errorf("mark profile quota exhausted after %v: %w", callErr, markErr)
		}
		if transition.Advanced && !transition.Stale && hooks.transition != nil {
			hooks.transition(selection, transition, callErr)
		}
		if !transition.Stale && transition.NextProfileID == nil {
			return llm.Message{}, "", llm.Usage{}, &taskLLMError{taskID: taskID, chainExhausted: transition.ChainExhausted, cause: callErr}
		}
		// No output was delivered to the caller, so replaying the same logical request on the next profile is safe.
	}
}

func streamTaskLLM(ctx context.Context, taskID string, req llm.CompletionRequest, hooks taskLLMStreamHooks) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		for {
			selection, err := hooks.current()
			if err != nil {
				yield(llm.StreamEvent{}, err)
				return
			}
			committed := false
			var pending []llm.StreamEvent
			var streamErr error
			retries, backoffOf := sameProviderRetryPolicy(selection.retry)
			// Same-provider safety-window retry: a transient failure before committed (no output delivered to the caller yet)
			// can be replayed as-is without duplicating model output or tool execution. After committed,
			// on ctx cancellation, or on deterministic/quota errors it breaks out and hands over to the existing pass-through/failover logic below.
			for attempt := 0; ; attempt++ {
				committed = false
				pending = nil
				streamErr = nil
				for event, err := range selection.provider.Stream(ctx, req) {
					if err != nil {
						streamErr = err
						break
					}
					if !committed && !streamEventCommitsOutput(event) {
						pending = append(pending, event)
						continue
					}
					if !committed {
						for _, buffered := range pending {
							if !yield(buffered, nil) {
								return
							}
						}
						pending = nil
						committed = true
					}
					if !yield(event, nil) {
						return
					}
				}
				if streamErr != nil && !committed && ctx.Err() == nil &&
					attempt < retries && isRetryableStreamError(streamErr) {
					backoff := backoffOf(attempt)
					log.Printf("[task-llm] task %s pre-commit stream failed, retrying the same provider after %v (%d/%d): %v",
						taskID, backoff, attempt+1, retries, streamErr)
					if sleepCtx(ctx, backoff) {
						break // ctx cancelled during backoff -> stop retrying
					}
					continue
				}
				break
			}
			if streamErr == nil {
				for _, buffered := range pending {
					if !yield(buffered, nil) {
						return
					}
				}
				return
			}
			// profileID=0 means the explicit chain was cleared while this stable task
			// bundle was still in use. Agent/global fallback errors follow the legacy
			// behavior and never mutate task failover state.
			if selection.profileID == 0 || !isQuotaExhaustedError(streamErr) {
				for _, buffered := range pending {
					if !yield(buffered, nil) {
						return
					}
				}
				yield(llm.StreamEvent{}, streamErr)
				return
			}
			transition, markErr := hooks.exhaust(selection, streamErr)
			if markErr != nil {
				cause := fmt.Errorf("mark profile quota exhausted after %v: %w", streamErr, markErr)
				if committed {
					// Output may already have driven tool execution. Report the persistence
					// failure, but classify it as router-handled so the worker does not
					// replay the entire intent and duplicate those side effects.
					yield(llm.StreamEvent{}, &taskLLMError{taskID: taskID, cause: cause})
				} else {
					yield(llm.StreamEvent{}, cause)
				}
				return
			}
			if transition.Advanced && !transition.Stale && hooks.transition != nil {
				hooks.transition(selection, transition, streamErr)
			}
			if committed || (!transition.Stale && transition.NextProfileID == nil) {
				yield(llm.StreamEvent{}, &taskLLMError{taskID: taskID, chainExhausted: transition.ChainExhausted, cause: streamErr})
				return
			}
			// No event reached the caller, so replaying the same logical request on
			// the next profile cannot duplicate model output or tool execution.
		}
	}
}

func streamEventCommitsOutput(event llm.StreamEvent) bool {
	switch event.Type {
	case llm.SETextDelta, llm.SEThinkingDelta, llm.SEToolInputJSON:
		return event.Text != ""
	case llm.SEToolUseStart, llm.SEMessageDelta, llm.SEMessageStop:
		return true
	default:
		return false
	}
}

// The [default] number of retries against the same provider inside the pre-commit safety window. The SDK's doStream only retries the connection
// phase (before a 200 arrives); once the stream starts, a mid-stream disconnect / overloaded / in-stream 429 and other transient failures bubble
// straight up as model_error with zero retries. As long as not a single token has been handed to the caller (!committed), replaying
// the exact same request cannot duplicate model output or tool side effects, so this layer of same-provider backoff retry is added here,
// keeping such jitter from forcing a full re-run of the intent. It can be overridden by the LLM profile's retry settings / the global retry policy.
const sameProviderStreamRetries = 2

// sameProviderRetryBackoff is the [default] backoff before the attempt-th retry (0.5s, 1s, ... capped at 4s),
// in the same style as the SDK's exponential ladder but with a lower cap, so the worker's wrap-up/cancel response is not held up.
// Exposed as a variable so tests can zero the backoff.
var sameProviderRetryBackoff = func(attempt int) time.Duration {
	return min(500*time.Millisecond*(1<<attempt), 4*time.Second)
}

// sameProviderRetryPolicy resolves which same-provider retry parameters this call uses: a configured attempt count
// is used as-is (negative = disable this retry layer); a configured interval replaces the exponential backoff with a fixed one; with neither set it is
// byte-for-byte identical to before this became configurable.
func sameProviderRetryPolicy(r agent.RetryConfig) (retries int, backoff func(int) time.Duration) {
	retries, backoff = sameProviderStreamRetries, sameProviderRetryBackoff
	if r.StreamAttempts != 0 {
		retries = max(r.StreamAttempts, 0)
	}
	if r.StreamInterval > 0 {
		d := r.StreamInterval
		backoff = func(int) time.Duration { return d }
	}
	return retries, backoff
}

// isRetryableStreamError decides whether a "pre-commit stream failure" is worth replaying on the same provider.
// Transient transport breaks / provider overload / rate limiting recover by themselves and are safe to retry; these three classes are not retried:
//   - quota exhausted: handled by profile failover, do not burn retries here
//   - context too long: replaying the same request will not help, let the harness's reactive compaction handle it
//   - deterministic 4xx rejections (400/401/403/404/422): they fail the same way on any provider
func isRetryableStreamError(err error) bool {
	if err == nil {
		return false
	}
	if isQuotaExhaustedError(err) {
		return false
	}
	s := strings.ToLower(err.Error())
	if strings.Contains(s, "too long") || strings.Contains(s, "context length") ||
		strings.Contains(s, "context_length") || strings.Contains(s, "maximum context") ||
		strings.Contains(s, "status 413") {
		return false
	}
	for _, code := range []string{"status 400", "status 401", "status 403", "status 404", "status 422"} {
		if strings.Contains(s, code) {
			return false
		}
	}
	// Everything else (transport reset/EOF/timeout, 408/429/5xx, in-stream error events such as anthropic's
	// overloaded_error) is treated as transient and retryable.
	return true
}

// CompactionWindow mirrors current()'s precedence so the context window always
// matches the provider the role will actually stream on.
func (r *taskLLMRuntime) CompactionWindow() int {
	if _, cfg, ok := r.s.agentBindingProvider(r.agentKey); ok {
		return cfg.CompactionWindow()
	}
	taskNum, err := parseTaskID(r.taskID)
	if err != nil {
		return (agent.Config{}).CompactionWindow()
	}
	chain, err := r.s.m.pg.TaskLLMProfiles(taskNum)
	if err != nil {
		return (agent.Config{}).CompactionWindow()
	}
	if len(chain) == 0 {
		if _, cfg, ok := r.s.globalProvider(); ok {
			return cfg.CompactionWindow()
		}
		return (agent.Config{}).CompactionWindow()
	}
	minimum := 0
	for _, entry := range chain {
		if cfg, ok := r.s.loadProfileConfig(entry.ProfileID); ok {
			window := cfg.CompactionWindow()
			if minimum == 0 || window < minimum {
				minimum = window
			}
		}
	}
	if minimum == 0 {
		return (agent.Config{}).CompactionWindow()
	}
	return minimum
}

// agentBindingProvider resolves the profile a role is explicitly bound to
// (agents.llm_profile_id) — the highest-precedence level for task agents. ok=false
// when the role has no binding or the bound profile no longer builds, so callers
// fall through to the task chain. A bound profile stays exclusive unless
// llm_pool_bind_fallback is on, which is what poolForBinding encodes.
func (s *Server) agentBindingProvider(agentKey string) (llm.Provider, agent.Config, bool) {
	id := s.effectiveProfileForAgent(agentKey, nil)
	if id == nil {
		return nil, agent.Config{}, false
	}
	prov, cfg, ok := s.providerForProfile(*id)
	if !ok {
		return nil, agent.Config{}, false
	}
	return s.poolForBinding(*id, prov, cfg), cfg, true
}

// globalProvider returns the process-wide provider (persisted active profile or
// environment config) — the last resort once a role has neither a binding nor a
// task chain.
func (s *Server) globalProvider() (llm.Provider, agent.Config, bool) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	if !s.llmOn || s.llmProv == nil {
		return nil, agent.Config{}, false
	}
	return s.llmProv, s.llmCfg, true
}

// taskRuntimeAvailable reports whether every listed role can resolve a provider
// under the runtime precedence in current(): the role's own binding first, then
// the task chain, then global. An exhausted chain is a hard stop for unbound
// roles rather than a silent fall through to global — same as current().
func (s *Server) taskRuntimeAvailable(t *Task, agentKeys ...string) bool {
	if t == nil || len(agentKeys) == 0 {
		return false
	}
	state := t.llmStateSnapshot()
	unboundReady := false
	if len(state.ProfileIDs) > 0 {
		if state.ActiveID != nil {
			_, _, unboundReady = s.providerForProfile(*state.ActiveID)
		}
	} else {
		_, _, unboundReady = s.globalProvider()
	}
	for _, key := range agentKeys {
		if _, _, ok := s.agentBindingProvider(key); ok {
			continue
		}
		if !unboundReady {
			return false
		}
	}
	return true
}

// taskAgentBuildHook is a test seam: it runs inside a bundle build so a test can
// hold the build open and assert that the cache mutex is not held meanwhile. It is
// nil in production.
var taskAgentBuildHook func()

func (s *Server) invalidateTaskAgents() {
	s.taskAgentMu.Lock()
	s.taskAgents = map[string]*taskAgentBundle{}
	// Bump the generation so a build that is already running outside the lock
	// cannot publish a bundle derived from the settings this call just replaced.
	s.taskAgentGen++
	s.taskAgentMu.Unlock()
}

// agentsForTask returns the cached agent bundle for a task, building it on first
// use. The build is expensive (it dials the jump host, resolves the egress pool,
// reads settings and wires MCP tools), so it must not run under a lock shared by
// every task: the console's task list calls resolvedTaskStatus → Engine.ReadyFor →
// this function for each task, and holding one process-wide mutex across a slow
// dial blocked the task list (and the whole page) for as long as the dial took.
//
// Concurrent callers for the same task are still serialized by a per-task lock, and
// a build that raced an invalidation is discarded instead of cached.
func (s *Server) agentsForTask(t *Task) *taskAgentBundle {
	s.taskAgentMu.Lock()
	if s.taskAgents == nil {
		s.taskAgents = map[string]*taskAgentBundle{}
	}
	if bundle := s.taskAgents[t.ID]; bundle != nil {
		s.taskAgentMu.Unlock()
		return bundle
	}
	if s.taskAgentBuilds == nil {
		s.taskAgentBuilds = map[string]*sync.Mutex{}
	}
	buildMu := s.taskAgentBuilds[t.ID]
	if buildMu == nil {
		buildMu = &sync.Mutex{}
		s.taskAgentBuilds[t.ID] = buildMu
	}
	gen := s.taskAgentGen
	s.taskAgentMu.Unlock()

	buildMu.Lock()
	defer buildMu.Unlock()
	// Another goroutine may have finished the build while this one waited.
	s.taskAgentMu.Lock()
	if bundle := s.taskAgents[t.ID]; bundle != nil {
		s.taskAgentMu.Unlock()
		return bundle
	}
	if gen != s.taskAgentGen {
		// Settings changed while this goroutine queued: rebuild from the current
		// state instead of publishing a bundle built from the replaced settings.
		gen = s.taskAgentGen
	}
	s.taskAgentMu.Unlock()
	bundle := s.buildTaskAgentBundle(t)
	s.taskAgentMu.Lock()
	if gen == s.taskAgentGen {
		if s.taskAgents == nil {
			s.taskAgents = map[string]*taskAgentBundle{}
		}
		s.taskAgents[t.ID] = bundle
	}
	s.taskAgentMu.Unlock()
	return bundle
}

// buildTaskAgentBundle constructs one task's planner/worker/main agents. It runs
// WITHOUT taskAgentMu held: every call it makes (jump-host dial, egress pool, MCP
// wiring, settings reads) can block, and none of them need the cache lock.
func (s *Server) buildTaskAgentBundle(t *Task) *taskAgentBundle {
	if taskAgentBuildHook != nil {
		taskAgentBuildHook()
	}
	s.ensureTaskJump(t)
	s.ensureTaskEgressPool(t)
	proxyAddr, proxyCA := s.m.ProxyAddr(), s.m.ProxyCACert()
	if addr, ca, ok := s.m.TaskProxy(int64Of(t.ID)); ok {
		proxyAddr, proxyCA = addr, ca
	}
	goalRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "goals"}
	plannerRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "planner"}
	workerRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "worker"}
	mainRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "mainagent"}
	tx := transcript.NewStore(filepath.Join(s.m.dir, "transcripts"))
	// A revealed credential must not sit in the transcript: the live turn shows it to
	// the model, the durable copy keeps only the action and the account id.
	tx.SetRedactor(agent.NewAccountTranscriptRedactor().Redact)
	window := workerRuntime.CompactionWindow()
	// The vision lane is wired as one closure for the agents that can read a screenshot.
	// It resolves the same per-intent run directory the worker's tools are rooted in, so
	// analyze_image cannot reach outside it, and it errors clearly when no vision profile
	// is configured instead of offering a tool that always fails.
	visionAnalyze := func(ctx context.Context, imagePath, question string) (string, error) {
		info := agent.RunInfoFrom(ctx)
		if info.TaskID <= 0 {
			return "", fmt.Errorf("analyze_image needs a task run")
		}
		runDir := agent.EnsureRunDir(s.m.dir, info.TaskID, info.IntentID)
		// browser_session screenshots land in the task's protected evidence tree, so the
		// vision lane must be able to read that root too - otherwise a worker cannot ask
		// what its own screenshot shows.
		evidenceRoot := filepath.Join(s.m.dir, "data", "protected", "tasks", strconv.FormatInt(info.TaskID, 10))
		return s.analyzeImage(ctx, runDir, imagePath, question, evidenceRoot)
	}
	uaSuffix := resolveTaskUASuffix(s.m.pg, t.Description)
	if uaSuffix != "" {
		log.Printf("[policy] task %s: program-required User-Agent suffix %s applied to all agents", t.ID, uaSuffix)
	}
	wk := agent.NewWorker(workerRuntime, "task-router", s.m.dir, tx, window, s.agentMaxTurns("worker"))
	wk.SetVisionAnalyzer(visionAnalyze)
	wk.SetOOB(s.oobCollaborator())                                                  // oob_create/oob_hits: prove a blind class by the target calling back
	wk.SetHuntMemory(s.huntMemory())                                                // hunt_memory: what earlier tasks learned about these hosts
	wk.SetKB(s.kbStore())                                                           // kb_search/kb_show/kb_add: experiential playbooks
	wk.SetCaptureEnabled(func() bool { return s.m != nil && s.m.TrafficEnabled() }) // AG-15: capture-off downgrades HTTP findings
	wk.SetLegislation(s.legislationStore())                                         // superset adapter over the same store (must follow SetKB until a dedicated field lands)
	if s.m != nil && s.m.pg != nil {
		wk.SetTargetLearningStore(s.m.pg, s.verifyTrafficExchange)
	}
	wk.SetFindingRecorder(s.evidenceStore())
	wk.SetCompactionWindowResolver(workerRuntime.CompactionWindow)
	wk.SetNonStreaming(workerRuntime.nonStreaming)                                              // follow the streaming switch of the task's currently active profile (read every round)
	wk.SetMaxTokens(workerRuntime.maxTokens)                                                    // same as above, the output cap also follows the currently active profile
	wk.SetNoaEnabled(s.m.NoaCompactionEnabled)                                                  // experimental: noa context compaction (platform-level switch, read every run)
	wk.SetFreshContext(func() bool { return os.Getenv("OBSIDRA_FRESH_WORKER_CONTEXT") == "1" }) // fresh-context-per-intent (state pack instead of transcript resume)
	wk.SetRunTimeout(time.Duration(s.agentRunSeconds("worker")) * time.Second)
	wk.SetProxy(proxyAddr, proxyCA)
	wk.SetUASuffix(uaSuffix)
	wk.SetEgressProxies(t.EgressProxies)
	wk.SetWebSearch(s.webSearchFor("worker"))
	wk.SetConstraintInject(s.constraintInjectWorker) // operating-constraint injection for the worker (configurable, on by default)
	pl := agent.NewPlanner(plannerRuntime, "task-router", s.m.dir, tx, plannerRuntime.CompactionWindow(), s.agentMaxTurns("planner"))
	pl.SetFindingRecorder(s.evidenceStore())
	pl.SetOOB(s.oobCollaborator()) // the planner files findings too; blind classes need the proof tools
	pl.SetCompactionWindowResolver(plannerRuntime.CompactionWindow)
	pl.SetNonStreaming(plannerRuntime.nonStreaming)
	pl.SetMaxTokens(plannerRuntime.maxTokens)
	pl.SetNoaEnabled(s.m.NoaCompactionEnabled) // experimental: noa context compaction (platform-level switch, read every run)
	pl.SetKillWork(s.engine.KillWork)
	pl.SetSteerWork(s.engine.SteerWork)
	pl.SetProxy(proxyAddr, proxyCA)
	pl.SetUASuffix(uaSuffix)
	pl.SetEgressProxies(t.EgressProxies)
	pl.SetWebSearch(s.webSearchFor("planner"))
	pl.SetConstraintInject(s.constraintInjectPlanner) // operating-constraint injection for the planner (configurable, on by default)
	// cold-digest section 7: background compaction of cold nodes. What the engine's authoritative resolver actually drives is this per-task planner
	// (agentsForTask), so the Compactor must be attached here. The task-routed planner provider (section 4: same model as the agent,
	// resolved through the task LLM chain) generates the body in a single Complete call.
	pl.SetCompactor(agent.NewCompactor(plannerRuntime, "task-router"))
	pl.SetHuntMemory(s.huntMemory())                                                // recall what earlier tasks learned before generating directions
	pl.SetKB(s.kbStore())                                                           // experiential playbook KB for planning
	pl.SetCaptureEnabled(func() bool { return s.m != nil && s.m.TrafficEnabled() }) // AG-15
	pl.SetLegislation(s.legislationStore())                                         // pending KB legislation proposals for review/apply
	if s.m != nil && s.m.pg != nil {
		pl.SetTargetLearningStore(s.m.pg, s.verifyTrafficExchange)
	}
	s.wireTaskLessons(t, wk, pl) // RSI lessons: shadow log or code-owned prompt block
	main := agent.NewMainAgent(mainRuntime, "task-router", s.m.dir, tx, mainRuntime.CompactionWindow(), s.agentMaxTurns("mainagent"))
	main.SetVisionAnalyzer(visionAnalyze)
	main.SetFindingRecorder(s.evidenceStore())
	main.SetCaptureEnabled(func() bool { return s.m != nil && s.m.TrafficEnabled() }) // AG-15
	main.SetOOB(s.oobCollaborator())                                                  // same gate applies to the human-facing agent's filings
	main.SetCompactionWindowResolver(mainRuntime.CompactionWindow)
	main.SetNonStreaming(mainRuntime.nonStreaming)
	main.SetMaxTokens(mainRuntime.maxTokens)
	main.SetNoaEnabled(s.m.NoaCompactionEnabled) // experimental: noa context compaction (platform-level switch, read every run)
	main.SetProxy(proxyAddr, proxyCA)
	main.SetUASuffix(uaSuffix)
	main.SetEgressProxies(t.EgressProxies)
	main.SetWebSearch(s.webSearchFor("mainagent"))
	main.SetSteerWork(s.engine.SteerWork) // steer_work: a human steering running work in real time
	return &taskAgentBundle{
		runtime: goalRuntime, plannerRuntime: plannerRuntime, workerRuntime: workerRuntime,
		mainRuntime: mainRuntime, pl: pl, wk: wk, main: main,
	}
}

func (s *Server) syncTaskLLMState(pt *db.Task) {
	if pt == nil {
		return
	}
	id := fmt.Sprintf("%d", pt.ID)
	s.m.mu.Lock()
	if task := s.m.tasks[id]; task != nil {
		task.setLLMState(pt.LLMProfileID, pt.ActiveLLMProfileID, pt.LLMProfileIDs, pt.LLMChainRevision, pt.LLMFailoverState, pt.LLMFailoverReason)
	}
	s.m.mu.Unlock()
}

func (s *Server) emitTaskLLMTransition(t *Task, transition db.TaskLLMTransition, cause error) {
	if t == nil {
		return
	}
	previous := s.llmAuditProfile(transition.PreviousProfileID)
	var next *llmAuditProfile
	if transition.NextProfileID != nil {
		next = s.llmAuditProfile(*transition.NextProfileID)
	}
	mode := "automatic"
	kind := "llm_switch"
	summary := fmt.Sprintf("%s quota exhausted", llmAuditProfileLabel(previous))
	if transition.NextProfileID != nil {
		summary += fmt.Sprintf(", subsequent calls switched to %s", llmAuditProfileLabel(next))
	} else {
		mode = "exhausted"
		kind = "llm_failover"
		summary += ", the profile chain is exhausted"
	}
	metadata, _ := json.Marshal(llmActivityMetadata{LLMTransition: llmTransitionAudit{
		Mode: mode, Reason: cause.Error(), Previous: previous, Next: next,
	}})
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: kind, IsError: transition.ChainExhausted, Summary: summary, Detail: cause.Error(), Metadata: metadata})
	log.Printf("[llm-failover] task %s: %s", t.ID, summary)
}

func (s *Server) llmAuditProfile(id int64) *llmAuditProfile {
	if id <= 0 || s.m == nil || s.m.pg == nil {
		return nil
	}
	p, err := s.m.pg.ProfileByID(id)
	if err != nil || p == nil {
		return &llmAuditProfile{ID: id, Name: fmt.Sprintf("Profile #%d", id)}
	}
	return &llmAuditProfile{ID: p.ID, Name: p.Name, Format: p.Format, Model: p.Model}
}

func llmAuditProfileLabel(profile *llmAuditProfile) string {
	if profile == nil {
		return "Default profile"
	}
	name := profile.Name
	if name == "" {
		name = fmt.Sprintf("Profile #%d", profile.ID)
	}
	detail := []string{}
	if profile.Format != "" {
		detail = append(detail, profile.Format)
	}
	if profile.Model != "" {
		detail = append(detail, profile.Model)
	}
	if len(detail) == 0 {
		return name
	}
	return fmt.Sprintf("%s (%s)", name, strings.Join(detail, " / "))
}

func sameOptionalID(a, b *int64) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func (s *Server) emitManualTaskLLMSwitch(t *Task, previousID, nextID *int64) db.Activity {
	previous := (*llmAuditProfile)(nil)
	next := (*llmAuditProfile)(nil)
	if previousID != nil {
		previous = s.llmAuditProfile(*previousID)
	}
	if nextID != nil {
		next = s.llmAuditProfile(*nextID)
	}
	summary := fmt.Sprintf("User manually switched the task LLM from %s to %s", llmAuditProfileLabel(previous), llmAuditProfileLabel(next))
	metadata, _ := json.Marshal(llmActivityMetadata{LLMTransition: llmTransitionAudit{
		Mode: "manual", Reason: "User manually switched the task LLM", Previous: previous, Next: next,
	}})
	return s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "llm_switch", Summary: summary, Detail: summary, Metadata: metadata})
}
