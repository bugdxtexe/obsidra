package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"log"
	"os"
	"path/filepath"
	"regexp"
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

// seatLockMarkers identify a gateway seat lock (HTTP 409 machine_locked /
// "seat is in use"): the upstream seat is held by another machine, so the same
// profile is guaranteed to fail again until the seat is released. The lock is
// profile-scoped rather than request-shaped, so the task chain fails over to
// the next profile instead of treating it like a deterministic request error.
var seatLockMarkers = []string{"machine_locked", "seat is in use"}

func isSeatLockedError(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	for _, marker := range seatLockMarkers {
		if strings.Contains(s, marker) {
			return true
		}
	}
	return false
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
	current func() (taskLLMSelection, error)
	exhaust func(taskLLMSelection, error) (db.TaskLLMTransition, error)
	// failover advances the task chain cursor past a profile that failed for a
	// transient, profile-scoped reason (a gateway seat lock) without marking it
	// quota exhausted, so the same logical call can retry on the next profile and
	// subsequent calls start there.
	failover   func(taskLLMSelection, error) (db.TaskLLMTransition, error)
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
	return r.currentForContextExcluding(ctx, nil)
}

// currentForContextExcluding is currentForContext with a per-logical-call set of
// profiles that already returned a seat lock. Preference routing must not send a
// retry straight back to a profile this call just found locked, or a scout call
// could bounce on the same preferred fast profile instead of reaching the next
// ready one. Production hooks populate excluded; nil is the normal path.
func (r *taskLLMRuntime) currentForContextExcluding(ctx context.Context, excluded map[int64]bool) (taskLLMSelection, error) {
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
			for id := range excluded {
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

// compactionLimits returns a conservative long-run context policy for the
// task's eligible chain: the earliest explicit trigger and the largest output
// reservation among profiles the worker may actually stream on. This matches
// CompactionWindow's minimum-window safety and avoids applying one profile's
// threshold to a request routed to another profile (fast/alt-vendor routing).
// Unresolvable → zero limits, i.e. historical defaults.
func (r *taskLLMRuntime) compactionLimits() agent.CompactionLimits {
	if _, cfg, ok := r.s.agentBindingProvider(r.agentKey); ok {
		return cfg.CompactionLimits()
	}
	taskNum, err := parseTaskID(r.taskID)
	if err != nil {
		cfg, _ := r.activeCfg()
		return cfg.CompactionLimits()
	}
	chain, err := r.s.m.pg.TaskLLMProfiles(taskNum)
	if err != nil || len(chain) == 0 {
		cfg, _ := r.activeCfg()
		return cfg.CompactionLimits()
	}
	var out agent.CompactionLimits
	for _, entry := range chain {
		if cfg, ok := r.s.loadProfileConfig(entry.ProfileID); ok {
			lim := cfg.CompactionLimits()
			if lim.ThresholdTokens > 0 && (out.ThresholdTokens == 0 || lim.ThresholdTokens < out.ThresholdTokens) {
				out.ThresholdTokens = lim.ThresholdTokens
			}
			if lim.MaxOutputTokens > out.MaxOutputTokens {
				out.MaxOutputTokens = lim.MaxOutputTokens
			}
		}
	}
	return out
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
// exhausted, how to advance past a transient seat lock without marking it
// exhausted, and how to emit a failover transition.
func (r *taskLLMRuntime) streamHooks(ctx context.Context) taskLLMStreamHooks {
	// seatLocked tracks profiles that returned a gateway seat lock during this
	// logical call. The preference selector skips them, and the cursor-advance
	// helper does not hand the call back to them when the active cursor itself was
	// one of them.
	var seatLocked map[int64]bool
	return taskLLMStreamHooks{
		current: func() (taskLLMSelection, error) { return r.currentForContextExcluding(ctx, seatLocked) },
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
		failover: func(selection taskLLMSelection, cause error) (db.TaskLLMTransition, error) {
			if seatLocked == nil {
				seatLocked = map[int64]bool{}
			}
			seatLocked[selection.profileID] = true
			// Feed the same process-wide breaker the LLM pool uses: a seat-locked
			// profile is transiently unhealthy, so preference routing and pool
			// failover skip it while it keeps failing instead of every call paying
			// the 409 again.
			if r.s.llmHealth != nil {
				r.s.llmHealth.Trip(selection.profileID, cause.Error(), false)
			}
			taskNum, _ := parseTaskID(r.taskID)
			transition, err := r.s.advanceTaskLLMProfileForSeatLock(taskNum, selection.profileID, selection.revision, seatLocked)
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
	seatLockFailovers := 0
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
				attempt < retries && isRetryableTaskStreamError(callErr) {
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
		// profileID=0: the explicit chain has been cleared; agent/global fallback
		// errors keep their legacy pass-through behavior and never touch task
		// failover state. A non-failover error is passed through unchanged.
		if selection.profileID == 0 {
			return llm.Message{}, "", llm.Usage{}, callErr
		}
		quotaError := isQuotaExhaustedError(callErr)
		seatLocked := !quotaError && isSeatLockedError(callErr)
		if !quotaError && !seatLocked {
			return llm.Message{}, "", llm.Usage{}, callErr
		}
		var (
			transition db.TaskLLMTransition
			markErr    error
		)
		if seatLocked {
			if hooks.failover == nil {
				// Legacy callers/tests without a chain-advance hook: surface the
				// error unchanged instead of guessing a next profile.
				return llm.Message{}, "", llm.Usage{}, callErr
			}
			if seatLockFailovers++; seatLockFailovers > maxSeatLockFailovers {
				return llm.Message{}, "", llm.Usage{}, &taskLLMError{
					taskID:         taskID,
					chainExhausted: true,
					cause:          fmt.Errorf("seat-lock failover limit (%d) reached: %w", maxSeatLockFailovers, callErr),
				}
			}
			transition, markErr = hooks.failover(selection, callErr)
			if markErr != nil {
				return llm.Message{}, "", llm.Usage{}, fmt.Errorf("advance LLM profile after seat lock: %w", markErr)
			}
		} else {
			transition, markErr = hooks.exhaust(selection, callErr)
			if markErr != nil {
				return llm.Message{}, "", llm.Usage{}, fmt.Errorf("mark profile quota exhausted after %v: %w", callErr, markErr)
			}
		}
		if !transition.Stale && hooks.transition != nil && (transition.Advanced || (seatLocked && transition.ChainExhausted)) {
			hooks.transition(selection, transition, callErr)
		}
		if !transition.Stale && transition.NextProfileID == nil {
			chainExhausted := transition.ChainExhausted
			if seatLocked {
				chainExhausted = true
			}
			return llm.Message{}, "", llm.Usage{}, &taskLLMError{taskID: taskID, chainExhausted: chainExhausted, cause: callErr}
		}
		// No output was delivered to the caller, so replaying the same logical request on the next profile is safe.
	}
}

func streamTaskLLM(ctx context.Context, taskID string, req llm.CompletionRequest, hooks taskLLMStreamHooks) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		seatLockFailovers := 0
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
					attempt < retries && isRetryableTaskStreamError(streamErr) {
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
			if selection.profileID == 0 {
				for _, buffered := range pending {
					if !yield(buffered, nil) {
						return
					}
				}
				yield(llm.StreamEvent{}, streamErr)
				return
			}
			quotaError := isQuotaExhaustedError(streamErr)
			seatLocked := !quotaError && isSeatLockedError(streamErr)
			if !quotaError && !seatLocked {
				for _, buffered := range pending {
					if !yield(buffered, nil) {
						return
					}
				}
				yield(llm.StreamEvent{}, streamErr)
				return
			}
			var (
				transition db.TaskLLMTransition
				markErr    error
			)
			if seatLocked {
				if hooks.failover == nil {
					for _, buffered := range pending {
						if !yield(buffered, nil) {
							return
						}
					}
					yield(llm.StreamEvent{}, streamErr)
					return
				}
				if seatLockFailovers++; seatLockFailovers > maxSeatLockFailovers {
					yield(llm.StreamEvent{}, &taskLLMError{
						taskID:         taskID,
						chainExhausted: true,
						cause:          fmt.Errorf("seat-lock failover limit (%d) reached: %w", maxSeatLockFailovers, streamErr),
					})
					return
				}
				transition, markErr = hooks.failover(selection, streamErr)
				if markErr != nil {
					cause := fmt.Errorf("advance LLM profile after seat lock: %w", markErr)
					if committed {
						// Output may already have driven tool execution. Report the
						// failure, but classify it as router-handled so the worker does
						// not replay the entire intent and duplicate those side effects.
						yield(llm.StreamEvent{}, &taskLLMError{taskID: taskID, cause: cause})
					} else {
						yield(llm.StreamEvent{}, cause)
					}
					return
				}
			} else {
				transition, markErr = hooks.exhaust(selection, streamErr)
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
			}
			if !transition.Stale && hooks.transition != nil && (transition.Advanced || (seatLocked && transition.ChainExhausted)) {
				hooks.transition(selection, transition, streamErr)
			}
			if committed || (!transition.Stale && transition.NextProfileID == nil) {
				chainExhausted := transition.ChainExhausted
				if seatLocked && !transition.Stale && transition.NextProfileID == nil {
					chainExhausted = true
				}
				yield(llm.StreamEvent{}, &taskLLMError{taskID: taskID, chainExhausted: chainExhausted, cause: streamErr})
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

// maxSeatLockFailovers is a safety bound on how many profile advances one
// logical call may make while every profile it reaches returns a gateway seat
// lock. A finite chain stops at its number of ready profiles because the
// failover hook reports ChainExhausted when no later ready entry exists; this
// cap only guards against a misbehaving or continuously replaced chain looping
// forever. It is deliberately larger than any realistic task chain.
const maxSeatLockFailovers = 32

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

// sdkRetriedStatusRe matches the SDK's request-establishment error shape
// ("<prefix>: status <code>: <body>") for the statuses doStream already retries
// (third_party/obsidra-sdk/llm/retry.go: 408/429/500/502/503/504). Once the SDK
// returns that error its retry ladder is already exhausted, so replaying the
// same request again at the task layer only multiplies attempts. In-stream
// failures (an error event after a 200, transport reset after 200) never carry
// this shape and keep the task-layer safety-window retry.
var sdkRetriedStatusRe = regexp.MustCompile(`status (?:408|429|500|502|503|504):`)

// isRetryableStreamError decides whether a "pre-commit stream failure" is worth replaying on the same provider.
// Transient transport breaks / provider overload / in-stream rate limiting recover by themselves and are safe to retry; these classes are not retried:
//   - quota exhausted: handled by profile failover, do not burn retries here
//   - gateway seat lock (409 machine_locked / "seat is in use"): profile-scoped and transient, handled by chain failover on the next profile
//   - a provider pool that already walked and exhausted its whole chain: replaying would retry every member again
//   - context too long: replaying the same request will not help, let the harness's reactive compaction handle it
//   - deterministic 4xx rejections (400/401/403/404/422): they fail the same way on any provider
//
// This is the generic transient classifier; the task LLM layer additionally
// excludes statuses the SDK already retried (see isRetryableTaskStreamError).
func isRetryableStreamError(err error) bool {
	if err == nil {
		return false
	}
	if isQuotaExhaustedError(err) || isSeatLockedError(err) || errors.Is(err, llmpool.ErrExhausted) {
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
	// Everything else (transport reset/EOF/timeout after a 200, in-stream error events such as anthropic's
	// overloaded_error, gateway 5xx without the SDK establishment shape) is treated as transient and retryable.
	return true
}

// isRetryableTaskStreamError narrows isRetryableStreamError for the task LLM
// layer: for a request-establishment error ("status 408/429/500/502/503/504")
// the SDK has already spent its retry ladder, so replaying the same request at
// the task layer multiplies attempts (up to 72 per logical call). Other callers
// of isRetryableStreamError (program insights' one retry against a raw provider
// call) keep treating those statuses as transient.
func isRetryableTaskStreamError(err error) bool {
	if !isRetryableStreamError(err) {
		return false
	}
	return !sdkRetriedStatusRe.MatchString(strings.ToLower(err.Error()))
}

// advanceTaskLLMProfileForSeatLock moves the task's LLM cursor past the profile
// that returned a seat lock (or past an already seat-locked cursor owner when a
// preference picked a later profile) without marking any profile quota
// exhausted: a gateway seat lock is transient and profile-scoped, so every entry
// keeps its status and exhausted_at untouched. Only later entries with
// status='ready' are considered, and profiles already seat-locked during this
// logical call are skipped so a retry never lands back on a known-locked profile.
//
// The cursor write is guarded by the same chain-revision check as the quota
// path: a chain edit that raced this call returns Stale so the caller re-resolves
// the replacement chain. When no later eligible ready entry exists, the cursor
// stays at the current (last valid ready) entry and ChainExhausted is reported
// for this call.
func (s *Server) advanceTaskLLMProfileForSeatLock(taskID, profileID, revision int64, excluded map[int64]bool) (db.TaskLLMTransition, error) {
	var out db.TaskLLMTransition
	out.PreviousProfileID = profileID
	if s.m == nil || s.m.pg == nil {
		return out, errors.New("task LLM store unavailable")
	}
	tx, err := s.m.pg.Begin()
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	var (
		active          sql.NullInt64
		currentRevision int64
	)
	if err := tx.QueryRow(`SELECT active_llm_profile_id, llm_chain_revision FROM tasks WHERE id=$1 FOR UPDATE`, taskID).Scan(&active, &currentRevision); err != nil {
		return out, err
	}
	if revision != currentRevision {
		out.Stale = true
		return out, tx.Commit()
	}
	if !active.Valid {
		out.ChainExhausted = true
		return out, tx.Commit()
	}
	baseID := active.Int64
	if baseID != profileID && !excluded[baseID] {
		// The cursor already points at another ready profile (a preference picked a
		// later profile, or another call advanced it). Hand the retry to the current
		// owner rather than moving the cursor or writing anything off.
		next := baseID
		out.NextProfileID = &next
		return out, tx.Commit()
	}
	out.PreviousProfileID = baseID
	var basePosition int
	if err := tx.QueryRow(`SELECT position FROM task_llm_profiles WHERE task_id=$1 AND profile_id=$2`, taskID, baseID).Scan(&basePosition); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			// The chain was replaced between selection and this failure; let the
			// caller re-resolve instead of advancing a chain we no longer know.
			out.Stale = true
			return out, tx.Commit()
		}
		return out, err
	}
	excludedIDs := make([]int64, 0, len(excluded))
	for id, locked := range excluded {
		if locked && id > 0 {
			excludedIDs = append(excludedIDs, id)
		}
	}
	query := `SELECT profile_id FROM task_llm_profiles
WHERE task_id=$1 AND position>$2 AND status='ready'`
	args := []any{taskID, basePosition}
	if len(excludedIDs) > 0 {
		query += ` AND NOT (profile_id = ANY($3::bigint[]))`
		args = append(args, excludedIDs)
	}
	query += ` ORDER BY position LIMIT 1`
	var next int64
	err = tx.QueryRow(query, args...).Scan(&next)
	if errors.Is(err, sql.ErrNoRows) {
		// No later ready profile is eligible: leave the cursor at the current/last
		// valid ready entry (no quota mark, no cursor clear) and let this call fail
		// with a clear chain-exhausted error.
		out.ChainExhausted = true
		return out, tx.Commit()
	}
	if err != nil {
		return out, err
	}
	if _, err := tx.Exec(`UPDATE tasks
SET active_llm_profile_id=$2, llm_profile_id=$2, llm_chain_revision=llm_chain_revision+1
WHERE id=$1`, taskID, next); err != nil {
		return out, err
	}
	out.Advanced = true
	out.NextProfileID = &next
	return out, tx.Commit()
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

// invalidateTaskAgent drops one task's cached planner/worker bundle so the next
// run rebuilds it from current settings and program-policy headers.
func (s *Server) invalidateTaskAgent(id string) {
	if s == nil || id == "" {
		return
	}
	s.taskAgentMu.Lock()
	delete(s.taskAgents, id)
	s.taskAgentMu.Unlock()
}

// workerVisibleSkills resolves the skill directories enabled for the worker
// agent so auto-routing cannot inject skills the operator disabled. It is read
// per run by the worker's prompt build, so visibility toggles apply without
// rebuilding cached task agents. A lookup/read failure returns nil, which keeps
// the router's legacy unrestricted behavior rather than silently starving every
// worker prompt.
func (s *Server) workerVisibleSkills() map[string]bool {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil
	}
	a, err := s.m.pg.GetAgentByKey("worker")
	if err != nil {
		log.Printf("[skills] worker visibility agent lookup failed: %v", err)
		return nil
	}
	if a == nil {
		return nil
	}
	names, err := s.m.pg.AgentSkillNames(a.ID)
	if err != nil {
		log.Printf("[skills] worker visibility load failed: %v", err)
		return nil
	}
	visible := make(map[string]bool, len(names))
	for _, n := range names {
		visible[n] = true
	}
	return visible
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
	} else if taskID := int64Of(t.ID); taskID > 0 {
		if signed := s.captureProxyURLForTask(taskID, false); signed != "" {
			proxyAddr = signed
		}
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
	policyHeaders := resolveTaskPolicyHeaders(s.m.pg, t)
	if len(policyHeaders) > 0 {
		log.Printf("[policy] task %s: resolved %d program-required researcher header(s) for agent guidance", t.ID, len(policyHeaders))
	}
	wk := agent.NewWorker(workerRuntime, "task-router", s.m.dir, tx, window, s.agentMaxTurns("worker"))
	wk.SetVisibleSkillsResolver(s.workerVisibleSkills)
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
	wk.SetCompactionLimitsResolver(workerRuntime.compactionLimits)
	wk.SetNonStreaming(workerRuntime.nonStreaming)                                              // follow the streaming switch of the task's currently active profile (read every round)
	wk.SetMaxTokens(workerRuntime.maxTokens)                                                    // same as above, the output cap also follows the currently active profile
	wk.SetNoaEnabled(s.m.NoaCompactionEnabled)                                                  // experimental: noa context compaction (platform-level switch, read every run)
	wk.SetFreshContext(func() bool { return os.Getenv("OBSIDRA_FRESH_WORKER_CONTEXT") == "1" }) // fresh-context-per-intent (state pack instead of transcript resume)
	wk.SetRunTimeout(time.Duration(s.agentRunSeconds("worker")) * time.Second)
	wk.SetProxy(proxyAddr, proxyCA)
	wk.SetUASuffix(uaSuffix)
	wk.SetPolicyHeaders(policyHeaders)
	wkHexMCP, wkHexSkill := hexBrainAvailability(s.m.pg, "worker")
	wk.SetHexBrainAvailability(wkHexMCP, wkHexSkill)
	wk.SetEgressProxies(t.EgressProxies)
	wk.SetWebSearch(s.webSearchFor("worker"))
	wk.SetConstraintInject(s.constraintInjectWorker) // operating-constraint injection for the worker (configurable, on by default)
	pl := agent.NewPlanner(plannerRuntime, "task-router", s.m.dir, tx, plannerRuntime.CompactionWindow(), s.agentMaxTurns("planner"))
	pl.SetFindingRecorder(s.evidenceStore())
	if s.m != nil && s.m.Traffic() != nil {
		pl.SetPassiveSignals(agent.NewTrafficSignalFeedSource(s.m.Traffic(), func(taskID int64) []string {
			scopes, err := s.m.Assets().ListTaskScope(taskID)
			if err != nil {
				return nil
			}
			return agent.ScopeHostsFromTaskScopes(scopes)
		}))
	}
	pl.SetOOB(s.oobCollaborator()) // the planner files findings too; blind classes need the proof tools
	pl.SetCompactionWindowResolver(plannerRuntime.CompactionWindow)
	pl.SetCompactionLimitsResolver(plannerRuntime.compactionLimits)
	pl.SetNonStreaming(plannerRuntime.nonStreaming)
	pl.SetMaxTokens(plannerRuntime.maxTokens)
	pl.SetNoaEnabled(s.m.NoaCompactionEnabled) // experimental: noa context compaction (platform-level switch, read every run)
	pl.SetKillWork(s.engine.KillWork)
	pl.SetSteerWork(s.engine.SteerWork)
	pl.SetProxy(proxyAddr, proxyCA)
	pl.SetUASuffix(uaSuffix)
	pl.SetPolicyHeaders(policyHeaders)
	plHexMCP, plHexSkill := hexBrainAvailability(s.m.pg, "planner")
	pl.SetHexBrainAvailability(plHexMCP, plHexSkill)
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
	s.wireTaskLessons(t, wk, pl)          // RSI lessons: shadow log or code-owned prompt block
	s.wireTaskStrategyOverlays(t, wk, pl) // active strategy overlays captured at bundle build
	main := agent.NewMainAgent(mainRuntime, "task-router", s.m.dir, tx, mainRuntime.CompactionWindow(), s.agentMaxTurns("mainagent"))
	main.SetVisionAnalyzer(visionAnalyze)
	main.SetFindingRecorder(s.evidenceStore())
	main.SetCaptureEnabled(func() bool { return s.m != nil && s.m.TrafficEnabled() }) // AG-15
	main.SetOOB(s.oobCollaborator())                                                  // same gate applies to the human-facing agent's filings
	main.SetCompactionWindowResolver(mainRuntime.CompactionWindow)
	main.SetCompactionLimitsResolver(mainRuntime.compactionLimits)
	main.SetNonStreaming(mainRuntime.nonStreaming)
	main.SetMaxTokens(mainRuntime.maxTokens)
	main.SetNoaEnabled(s.m.NoaCompactionEnabled) // experimental: noa context compaction (platform-level switch, read every run)
	main.SetProxy(proxyAddr, proxyCA)
	main.SetUASuffix(uaSuffix)
	main.SetPolicyHeaders(policyHeaders)
	mainHexMCP, mainHexSkill := hexBrainAvailability(s.m.pg, "mainagent")
	main.SetHexBrainAvailability(mainHexMCP, mainHexSkill)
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
	reason := "quota exhausted"
	if cause != nil && !isQuotaExhaustedError(cause) && isSeatLockedError(cause) {
		reason = "seat locked"
	}
	previous := s.llmAuditProfile(transition.PreviousProfileID)
	var next *llmAuditProfile
	if transition.NextProfileID != nil {
		next = s.llmAuditProfile(*transition.NextProfileID)
	}
	mode := "automatic"
	kind := "llm_switch"
	summary := fmt.Sprintf("%s %s", llmAuditProfileLabel(previous), reason)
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
