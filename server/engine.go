package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"obsidra-sdk/harness"
	"obsidra-sdk/llm"
	"obsidra/agent"
	"obsidra/db"
	"obsidra/egress"
	"obsidra/intercept"
)

// isFKViolation reports whether err is a Postgres foreign-key violation (SQLSTATE
// 23503) — e.g. an activity insert whose exploration_id has no parent row.
func isFKViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23503"
}

// dropReason classifies why an activity write was dropped, so the log can be
// grouped/analysed by cause rather than by raw error text.
func dropReason(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23503":
			return "fk_violation(23503,parent exploration missing)"
		case "23505":
			return "unique_violation(23505)"
		default:
			return "pg_error(" + pgErr.Code + ")"
		}
	}
	return "write_error"
}

// bumpDrop increments and returns the running count of dropped (unpersistable)
// activity records for a task. Concurrent planner + worker emits race here, so the
// counter is an atomic behind sync.Map. The count in the log shows loss scale at a
// glance instead of forcing a grep-and-count.
func (e *Engine) bumpDrop(taskID string) int64 {
	v, _ := e.dropCnt.LoadOrStore(taskID, new(int64))
	return atomic.AddInt64(v.(*int64), 1)
}

// preview collapses newlines and trims s to a short rune-safe snippet for one-line
// log output (avoids dumping a multi-KB summary/detail into the log).
func preview(s string, n int) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return string(r)
}

// model_error (provider/API failure: the LLM layer exhausted transient retries, or the stream broke mid-way after it started)
// A work item settling this way is neither "tried but unfinished" nor a real failure but external flakiness. Treating it as a permanent
// blocked would waste an intent, so this state is retried a few extra times with a backoff in between, giving the
// provider time to recover; if paused/stopped/cancelled during the retry, yield to the matching branch right away.
const (
	modelErrorRetries      = 2               // extra retries after a model_error settlement
	modelErrorRetryBackoff = 3 * time.Second // backoff before each retry
	workControlWaitTimeout = 30 * time.Second
)

var errWorkControlConflict = errors.New("work control conflict")

// retryableWorkerModelError excludes errors already handled by the task router.
// In particular, a quota error after partial streaming advances the task cursor
// for the next LLM call but must not replay this whole intent on the backup.
// modelErrorRequeueMarker records that a model_error intent was already returned to
// the frontier. A second exhaustion marks it blocked so an extended outage cannot
// spin the same intent forever.
const modelErrorRequeueMarker = "model_error_requeued"

// shouldRequeueModelError: a provider/API failure means the intent barely got a real
// attempt, so requeue it once rather than permanently blocking it.
func shouldRequeueModelError(reason harness.TerminalReason, err error, node *db.Node) bool {
	if reason != harness.ReasonModelError || err == nil || isTaskLLMChainExhausted(err) {
		return false
	}
	if node == nil {
		return true
	}
	return !strings.Contains(node.BlockedReason, modelErrorRequeueMarker)
}

func retryableWorkerModelError(reason harness.TerminalReason, err error) bool {
	return reason == harness.ReasonModelError && !isTaskLLMRuntimeError(err)
}

// Engine drives the event-driven exploration loop with real LLM agents
// (docs §4.3/§4.4): on asset/exploration-graph change (debounced) it wakes the
// planner, which reads the route, queries assets, judges goals and emits intents;
// N concurrent work agents claim intents and execute them. There is no
// simulation mode — an LLM provider is required. The planner/worker can be
// (re)installed at runtime (LLM configured from the UI); the loops always run
// but idle until an LLM is set.
type Engine struct {
	m        *Manager
	debounce time.Duration

	bc *Broadcaster // live activity pub/sub (SSE)

	started sync.Map // taskID -> bool, so Run is idempotent per task
	// noResultStarted dedupes the idle-checkpoint watcher per task.
	noResultStarted sync.Map
	lastAct         sync.Map // taskID -> int64 unix, last planner/worker activity (heartbeat)
	llmCalls        sync.Map // taskID -> *int64, actual planner/worker/main-agent LLM calls
	paused          sync.Map // taskID -> bool, user-paused (planner + workers idle but loops alive)
	deleting        sync.Map // taskID -> bool, delete barrier (no new task-owned writes)
	dropCnt         sync.Map // taskID -> *int64, running count of dropped (unpersistable) activity records

	// deleteMu makes installing the delete barrier atomic with registering a new
	// task operation. Once BeginDelete returns, every admitted writer is reflected
	// in inflight and every later writer is rejected.
	deleteMu sync.RWMutex

	// Every long-lived task goroutine (planner, workers and deadline coordinator)
	// runs under one task-scoped context. Successful deletion cancels that context,
	// waits for all goroutines, then releases every task-level Engine reference.
	runtimeMu sync.Mutex
	runtimes  map[string]*taskRuntime

	// rootCtx captures the server/engine lifecycle context from Run /
	// startDeadlineCoordinator so live budget edits (ExtendTaskTimeout on a
	// previously unlimited task) can start a deadline coordinator bound to it.
	rootCtxMu sync.RWMutex
	rootCtx   context.Context

	// per-task execution context: each planner.Plan / worker.Execute runs under it,
	// so pausing can CANCEL an in-flight run (not just skip the next one). Recreated
	// on resume since cancelling is one-shot. Every cancellation carries a named
	// cause so the activity trace can identify the initiating control path.
	execMu     sync.Mutex
	execCancel map[string]context.CancelCauseFunc
	execCtx    map[string]context.Context

	// Per-work control lets the planner kill a worker and lets the UI pause/cancel
	// one intent without pausing the whole task. The done channel closes only after
	// runWorkerStep has stopped writing and committed its final state.
	workMu sync.Mutex
	work   map[int64]*workExecution

	// Target lifecycle tracking: the last probe class per task and the epoch counter
	// bumped on every detected reset. See server/target_state.go.
	targetStateStarted sync.Map // taskID -> bool, dedupes the probe loop
	targetState        sync.Map // taskID -> string, last probe class
	targetEpoch        sync.Map // taskID -> int64, current epoch

	// steerBox queues planner course-corrections for a running work (keyed by intent
	// id). The worker's PreToolUse hook drains it before its next tool call and hands
	// the message to the model (blocking that call) so it re-plans — no kill needed.
	steerMu  sync.Mutex
	steerBox map[int64][]string

	// killGrace is how long a worker gets to write down what it already found
	// after kill_work, before its context is cancelled (see KillWork). <=0 uses
	// defaultKillGrace.
	killGrace time.Duration

	plannerRound sync.Map // taskID -> *int64, planner round counter (for UI round separators)

	// Task-level timeout (see docs/task-level-timeout-and-settlement.md):
	settling     sync.Map // taskID -> bool, the task has entered settlement (stop dispatching/claiming new intents)
	deadline     sync.Map // taskID -> int64 unix, absolute deadline (stamped on the first run; 0/absent = unlimited)
	stamped      sync.Map // taskID -> bool, whether first_run_at is stamped (stamped once per process)
	inflight     sync.Map // taskID -> *int64, count of running planner.Plan + worker.Execute (used to drain)
	coordStarted sync.Map // taskID -> bool, whether the deadline coordinator has started (dedup across Run/reload)

	// resolve returns a task's dedicated planner/worker (wired by the server as the
	// authoritative task-router). nil,nil means this task is deliberately unavailable
	// (for example an exhausted failover chain) — there is no global-pair fallback.
	resolve              func(t *Task) (*agent.Planner, *agent.Worker)
	resolveAuthoritative bool
	// readiness reports whether a global LLM provider is configured — the signal behind
	// Ready()/the llm_configured indicator. Wired once at startup; nil → not ready.
	readiness func() bool
	// reapLast rate-limits the stale-claim reaper to one query per intentReapInterval
	// per task, since it runs on the idle worker tick.
	reapLast sync.Map // taskID -> time.Time
}

type taskRuntime struct {
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

type workExecution struct {
	cancel  context.CancelCauseFunc
	done    chan error
	action  string // user action: pause | cancel
	killing bool   // planner called kill_work; wrap-up grace running
}

// nextPlannerRound returns the next planner round number for a task (1-based).
// SV-16: atomic increment on a shared counter; LoadOrStore(+1)/Store handed
// the same round to concurrent callers.
func (e *Engine) nextPlannerRound(taskID string) int {
	v, _ := e.plannerRound.LoadOrStore(taskID, new(int64))
	return int(atomic.AddInt64(v.(*int64), 1))
}

// Pause stops a task: marks it paused AND cancels any in-flight planner/worker run
// for it (a long worker.Execute would otherwise keep going until it finishes).
func (e *Engine) Pause(taskID string, cause error) {
	e.paused.Store(taskID, true)
	e.cancelExec(taskID, cause)
}

// BeginDelete installs an execution barrier before task data/files are removed.
// The temporary pause is not a user pause. The server serializes this transition
// with lifecycle admission and tells AbortDelete whether the persisted task is
// paused/queued if cleanup fails.
func (e *Engine) BeginDelete(taskID string) bool {
	e.deleteMu.Lock()
	if _, loaded := e.deleting.LoadOrStore(taskID, true); loaded {
		e.deleteMu.Unlock()
		return false
	}
	e.paused.Store(taskID, true)
	e.deleteMu.Unlock()
	e.cancelExec(taskID, agent.AbortTaskDeleted)
	return true
}

func (e *Engine) AbortDelete(taskID string, keepPaused bool) {
	e.deleteMu.Lock()
	if !e.IsDeleting(taskID) {
		e.deleteMu.Unlock()
		return
	}
	e.deleting.Delete(taskID)
	if !keepPaused {
		e.paused.Delete(taskID)
	}
	e.deleteMu.Unlock()
	// SV-7: settlement may have been marked while the delete was in flight
	// (settleTask, or its early returns on the deleting barrier). Leaving
	// settling set wedges the task: workers skip claiming forever and only a
	// restart recovers. Clear it and restart the deadline coordinator (its
	// marker is still held by the settled/aborted coordinator goroutine) so
	// an actually-due deadline settles again instead of never.
	wasSettling := e.isSettling(taskID)
	if wasSettling {
		e.settling.Delete(taskID)
		e.coordStarted.Delete(taskID)
	}
	if e.m != nil {
		if t, ok := e.m.Task(taskID); ok {
			if !keepPaused {
				t.Notify()
			}
			if wasSettling && t.timeoutSeconds() > 0 && !isTerminalStatus(t.lifecycleSnapshot().Status) {
				e.ensureDeadlineCoordinator(t, t.timeoutSeconds())
			}
		}
	}
}

func (e *Engine) IsDeleting(taskID string) bool {
	_, ok := e.deleting.Load(taskID)
	return ok
}

// registerTaskRoutines reserves count goroutines in the task runtime. Callers
// hold deleteMu for reading so StopTask cannot race WaitGroup.Add with Wait.
func (e *Engine) registerTaskRoutines(parent context.Context, taskID string, count int) *taskRuntime {
	e.runtimeMu.Lock()
	defer e.runtimeMu.Unlock()
	rt := e.runtimes[taskID]
	if rt == nil {
		ctx, cancel := context.WithCancel(parent)
		rt = &taskRuntime{ctx: ctx, cancel: cancel}
		e.runtimes[taskID] = rt
	}
	rt.wg.Add(count)
	return rt
}

func runTaskRoutine(rt *taskRuntime, fn func(context.Context)) {
	go func() {
		defer rt.wg.Done()
		fn(rt.ctx)
	}()
}

func (e *Engine) rememberRootCtx(ctx context.Context) {
	if e == nil || ctx == nil {
		return
	}
	e.rootCtxMu.Lock()
	if e.rootCtx == nil {
		e.rootCtx = ctx
	}
	e.rootCtxMu.Unlock()
}

func (e *Engine) coordinatorParentCtx() context.Context {
	if e != nil {
		e.rootCtxMu.RLock()
		ctx := e.rootCtx
		e.rootCtxMu.RUnlock()
		if ctx != nil {
			return ctx
		}
	}
	return context.Background()
}

// StopTask permanently stops every long-lived goroutine and removes all Engine
// state for a successfully deleted task. The delete barrier remains installed
// until cleanup finishes, so no new task operation can race the teardown.
func (e *Engine) StopTask(taskID string) {
	e.deleteMu.Lock()
	e.deleting.Store(taskID, true)
	e.deleteMu.Unlock()

	// TR-13: drop this task's traffic host-policy registrations so required
	// headers / RPS limits cannot bleed into other tasks sharing the hosts.
	if e.m != nil {
		if n, err := strconv.ParseInt(taskID, 10, 64); err == nil {
			e.m.clearTaskHostPolicies(n)
		}
	}

	e.cancelExec(taskID, agent.AbortTaskDeleted)
	e.runtimeMu.Lock()
	rt := e.runtimes[taskID]
	if rt != nil {
		rt.cancel()
	}
	e.runtimeMu.Unlock()
	if rt != nil {
		rt.wg.Wait()
	}

	e.execMu.Lock()
	if cancel := e.execCancel[taskID]; cancel != nil {
		cancel(agent.AbortTaskDeleted)
	}
	delete(e.execCancel, taskID)
	delete(e.execCtx, taskID)
	e.execMu.Unlock()

	e.runtimeMu.Lock()
	if e.runtimes[taskID] == rt {
		delete(e.runtimes, taskID)
	}
	e.runtimeMu.Unlock()

	e.started.Delete(taskID)
	e.noResultStarted.Delete(taskID)
	e.lastAct.Delete(taskID)
	e.llmCalls.Delete(taskID)
	e.paused.Delete(taskID)
	e.dropCnt.Delete(taskID)
	e.plannerRound.Delete(taskID)
	e.settling.Delete(taskID)
	e.deadline.Delete(taskID)
	e.stamped.Delete(taskID)
	e.inflight.Delete(taskID)
	e.coordStarted.Delete(taskID)
	e.targetStateStarted.Delete(taskID)
	e.targetState.Delete(taskID)
	e.targetEpoch.Delete(taskID)
	e.reapLast.Delete(taskID)
	e.deleteMu.Lock()
	e.deleting.Delete(taskID)
	e.deleteMu.Unlock()
}

// cancelExec cancels a task's current per-task exec context (any in-flight
// planner.Plan / worker.Execute), if present. Shared by Pause and the settle
// sequence's hard-drain backstop.
func (e *Engine) cancelExec(taskID string, cause error) {
	e.execMu.Lock()
	if cancel := e.execCancel[taskID]; cancel != nil {
		cancel(cause)
	}
	e.execMu.Unlock()
}

// Resume un-pauses a task and nudges a fresh planning round. The next exec under
// it gets a fresh (uncancelled) context.
func (e *Engine) Resume(t *Task) {
	// BeginDelete owns the pause barrier once deletion starts. A concurrent
	// resume must never clear it and let a planner/worker re-enter while cleanup
	// is waiting for task operations to drain.
	if t == nil {
		return
	}
	e.deleteMu.RLock()
	defer e.deleteMu.RUnlock()
	if e.IsDeleting(t.ID) {
		return
	}
	e.paused.Delete(t.ID)
	t.Notify()
}

// execContextFor returns a live per-task context derived from parent, recreating
// it if a prior pause cancelled it.
func (e *Engine) execContextFor(parent context.Context, taskID string) context.Context {
	e.execMu.Lock()
	defer e.execMu.Unlock()
	if e.IsPaused(taskID) {
		// never hand out a live context while paused (guards the claim→Execute race)
		c, cancel := context.WithCancelCause(parent)
		cancel(agent.AbortPausedRaceGuard)
		return c
	}
	if c := e.execCtx[taskID]; c != nil && c.Err() == nil {
		return c
	}
	c, cancel := context.WithCancelCause(parent)
	e.execCtx[taskID] = c
	e.execCancel[taskID] = cancel
	return c
}

// IsPaused reports whether a task is user-paused.
func (e *Engine) IsPaused(taskID string) bool {
	v, ok := e.paused.Load(taskID)
	return ok && v.(bool)
}

// Started reports whether the engine loops are running for a task.
func (e *Engine) Started(taskID string) bool {
	_, ok := e.started.Load(taskID)
	return ok
}

// LastActivity returns the unix time of the last planner/worker activity for a
// task (0 if none yet).
func (e *Engine) LastActivity(taskID string) int64 {
	if v, ok := e.lastAct.Load(taskID); ok {
		return v.(int64)
	}
	return 0
}

// BeginLLMCall/EndLLMCall track actual provider calls separately from the
// scheduler's task-operation counter. A task can have live loops while all of
// them are waiting for a trigger; that state must remain idle in the UI.
func (e *Engine) BeginLLMCall(taskID string) {
	v, _ := e.llmCalls.LoadOrStore(taskID, new(int64))
	atomic.AddInt64(v.(*int64), 1)
}

func (e *Engine) EndLLMCall(taskID string) {
	if v, ok := e.llmCalls.Load(taskID); ok {
		p := v.(*int64)
		// SV-16: CAS decrement floored at zero. Add(-1)+Store(0) could clobber
		// a concurrent BeginLLMCall increment that landed between the two.
		for {
			cur := atomic.LoadInt64(p)
			if cur <= 0 {
				return
			}
			if atomic.CompareAndSwapInt64(p, cur, cur-1) {
				return
			}
		}
	}
}

func (e *Engine) ActiveLLMCalls(taskID string) int64 {
	if v, ok := e.llmCalls.Load(taskID); ok {
		return atomic.LoadInt64(v.(*int64))
	}
	return 0
}

func (e *Engine) touch(taskID string) { e.lastAct.Store(taskID, time.Now().Unix()) }

func NewEngine(m *Manager) *Engine {
	return &Engine{m: m, debounce: 800 * time.Millisecond, bc: NewBroadcaster(),
		execCancel: map[string]context.CancelCauseFunc{}, execCtx: map[string]context.Context{},
		work: map[int64]*workExecution{}, steerBox: map[int64][]string{},
		runtimes: map[string]*taskRuntime{}}
}

// registerWork records the cancel for the work currently running intentID.
func (e *Engine) registerWork(intentID int64, cancel context.CancelCauseFunc) {
	e.workMu.Lock()
	e.work[intentID] = &workExecution{cancel: cancel, done: make(chan error, 1)}
	e.workMu.Unlock()
}

// detachWork removes the live control handle once Execute has returned. complete
// must be called after the final intent state write so a waiting cancel handler can
// safely delete the worker's blackboard output without racing a late write.
func (e *Engine) detachWork(intentID int64) (action string, complete func(error)) {
	e.workMu.Lock()
	run := e.work[intentID]
	if run != nil {
		delete(e.work, intentID)
		action = run.action
		run.cancel(agent.AbortWorkFinished) // release resources (no-op if already cancelled)
	}
	e.workMu.Unlock()
	e.steerMu.Lock()
	delete(e.steerBox, intentID) // drop any undelivered steering for a finished work
	e.steerMu.Unlock()
	if run == nil {
		return action, func(error) {}
	}
	return action, func(err error) { run.done <- err }
}

// ControlWork requests a user-visible pause or cancellation and waits until the
// worker has fully stopped writing. Cancellation cleanup is performed by the API
// handler after this returns; pause state is committed by runWorkerStep itself.
func (e *Engine) ControlWork(ctx context.Context, intentID int64, action string) error {
	if action != "pause" && action != "cancel" {
		return fmt.Errorf("unsupported work action %q", action)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	e.workMu.Lock()
	run := e.work[intentID]
	if run == nil {
		e.workMu.Unlock()
		return fmt.Errorf("%w: %w: intent %d has no running work right now (it may have finished or not been claimed)", errWorkControlConflict, agent.ErrWorkNotRunning, intentID)
	}
	if run.action != "" {
		e.workMu.Unlock()
		return fmt.Errorf("%w: intent %d is already running a %s operation", errWorkControlConflict, intentID, run.action)
	}
	run.action = action
	done := run.done
	cause := error(agent.AbortWorkPausedByUser)
	if action == "cancel" {
		cause = agent.AbortWorkCancelledByUser
	}
	run.cancel(cause)
	e.workMu.Unlock()

	timer := time.NewTimer(workControlWaitTimeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		e.releaseWorkControl(intentID, run, action)
		return fmt.Errorf("waiting for intent %d to settle %s: %w", intentID, action, ctx.Err())
	case <-timer.C:
		e.releaseWorkControl(intentID, run, action)
		return fmt.Errorf("waiting for intent %d to settle %s: %w", intentID, action, context.DeadlineExceeded)
	}
}

// releaseWorkControl drops only this caller's reservation after its wait is
// cancelled. The work context stays cancelled; runWorkerStep recognizes the
// named cancellation cause and settles the intent into the recoverable paused
// state even if the HTTP caller has gone away.
func (e *Engine) releaseWorkControl(intentID int64, run *workExecution, action string) {
	e.workMu.Lock()
	if current := e.work[intentID]; current == run && current.action == action {
		current.action = ""
	}
	e.workMu.Unlock()
}

func transitionIntentState(store *db.ExplorationStore, intentID int64, expected, state, token string) error {
	// DB-3 + P1-13: settlement must be fenced by the claim's random
	// unclaim token so a stale worker whose lease was reclaimed cannot
	// clobber the new owner's intent — not even when the re-claim reused
	// the same worker name, which the owner-name CAS could not fence out.
	// The expected-state CAS stays as the state half of the fence.
	if expected == "running" {
		return store.SettleIntentClaim(intentID, token, state)
	}
	changed, err := store.CompareAndSetIntentStateClaimed(intentID, token, expected, state)
	if err != nil {
		return err
	}
	if !changed {
		return fmt.Errorf("%w: intent %d is no longer in %s state", db.ErrIntentStateConflict, intentID, expected)
	}
	return nil
}

func shouldMarkCoverageForSettlement(state string) bool {
	return strings.TrimSpace(state) == "done"
}

func intentInputIDOf(payload json.RawMessage) int64 {
	var p struct {
		InputID int64 `json:"input_id"`
	}
	if json.Unmarshal(payload, &p) != nil || p.InputID <= 0 {
		return 0
	}
	return p.InputID
}

// settleIntentTerminal persists a terminal state through the compare-and-set and
// only then records its reason. SetIntentBlockedReason changes the state to
// blocked as a side effect; calling it first made every exhausted/blocked
// settlement fail its running→state CAS ("intent state changed concurrently").
func settleIntentTerminal(store *db.ExplorationStore, intentID int64, state, reason, token string) error {
	if err := transitionIntentState(store, intentID, "running", state, token); err != nil {
		return err
	}
	// Coverage ledger: mark tested_classes ONLY on completed ("done") intents so
	// blocked, timed-out, stopped, or no-write exhausted runs never falsely hide
	// untested parameters. When the intent targets a specific input_id, mark only
	// that parameter rather than every input on the route.
	if shouldMarkCoverageForSettlement(state) && store != nil && store.DB() != nil {
		if node, nerr := store.GetNode(intentID); nerr == nil && node != nil {
			class := intentClassOf(node.Payload)
			taskID, terr := store.TaskID()
			if class != "" && terr == nil && taskID > 0 {
				if inputID := intentInputIDOf(node.Payload); inputID > 0 {
					if _, merr := store.DB().MarkInputTested(context.Background(), taskID, inputID, class); merr != nil {
						log.Printf("[coverage] mark input %d tested for intent %d: %v", inputID, intentID, merr)
					}
				} else if _, merr := store.DB().MarkInputsTestedForIntent(context.Background(), taskID, intentID, class); merr != nil {
					log.Printf("[coverage] mark inputs tested for intent %d: %v", intentID, merr)
				}
			}
		}
	}
	if reason == "" {
		return nil
	}
	return store.SetIntentTerminalReason(intentID, reason)
}

// intentClassOf recovers the vulnerability class from an intent payload: the planner's
// structured field first, then the classifier over the summary text.
func intentClassOf(payload json.RawMessage) string {
	var p map[string]any
	if json.Unmarshal(payload, &p) != nil {
		return ""
	}
	for _, key := range []string{"vuln_class", "class"} {
		if v, ok := p[key].(string); ok && strings.TrimSpace(v) != "" {
			return db.NormalizeIntentClass(v)
		}
	}
	if ev, ok := p["ev"].(map[string]any); ok {
		if v, ok := ev["class"].(string); ok && strings.TrimSpace(v) != "" {
			return db.NormalizeIntentClass(v)
		}
	}
	if v, ok := p["summary"].(string); ok {
		return db.IntentClassFromSummary(v)
	}
	return ""
}

// maxSteersPerIntent caps undelivered course-corrections for one running
// work (SV-15): a worker that never reaches a tool boundary must not let the
// planner grow steerBox without bound, and the planner gets an honest
// queue-full error instead of a correction that will arrive stale, if ever.
const maxSteersPerIntent = 8

// SteerWork queues a mid-run course-correction for the work running intentID (the
// planner's steer_work tool). The worker delivers it before its next tool call and
// re-plans — no kill. Errors if no work is currently running that intent.
func (e *Engine) SteerWork(intentID int64, msg string) error {
	if strings.TrimSpace(msg) == "" {
		return fmt.Errorf("correction message must not be empty")
	}
	// SV-15: check-and-append under workMu so the work cannot finish (and
	// detachWork drop the box) between the running check and the append,
	// which queued corrections for dead work that the next run then drained
	// as if fresh. Lock order workMu -> steerMu; drainSteer takes steerMu
	// alone, so no inverse order exists.
	e.workMu.Lock()
	defer e.workMu.Unlock()
	if e.work[intentID] == nil {
		return fmt.Errorf("%w: intent %d has no running work right now (it may have finished or not been claimed)", agent.ErrWorkNotRunning, intentID)
	}
	e.steerMu.Lock()
	defer e.steerMu.Unlock()
	if len(e.steerBox[intentID]) >= maxSteersPerIntent {
		return fmt.Errorf("steer queue for intent %d is full (cap %d undelivered corrections): the work is not reaching a tool call to deliver them", intentID, maxSteersPerIntent)
	}
	e.steerBox[intentID] = append(e.steerBox[intentID], msg)
	return nil
}

// drainSteer pops the oldest queued steering message for intentID (FIFO), if any.
func (e *Engine) drainSteer(intentID int64) (string, bool) {
	e.steerMu.Lock()
	defer e.steerMu.Unlock()
	q := e.steerBox[intentID]
	if len(q) == 0 {
		return "", false
	}
	msg := q[0]
	if len(q) == 1 {
		delete(e.steerBox, intentID)
	} else {
		e.steerBox[intentID] = q[1:]
	}
	return msg, true
}

// steerHooks wraps the guard's hook runner so the planner can steer a running work:
// before each tool call it drains a queued course-correction (if any) and blocks the
// call, handing the message back to the model — which re-plans its next step instead
// of running the tool. No queued message → the guard behaves exactly as before.
// It is also responsible for continuing empty turns, see Stop.
// probedNoWriteNudge is the message injected when a worker stops after probing but before
// writing anything. It names the three honest exits so the model does not invent a finding
// to satisfy the check: write the observation, hand off, or say the direction is closed.
const probedNoWriteNudge = "[acceptance check] You ran probes this run but wrote nothing to the graph: no fact, no asset, no finding. " +
	"That result is not usable by the next round. Decide now, honestly: (1) if something was observed, record it with record_fact (including a negative result such as \"not injectable\", with the evidence), " +
	"(2) if an asset or endpoint was found, insert_assets and anchor it, (3) if the direction is exhausted with nothing to report, say so in one text sentence and stop. " +
	"Do not invent a finding to satisfy this check, and do not re-run probes whose output you already have."

type steerHooks struct {
	inner harness.HookRunner
	drain func() (string, bool)
	// nudges is how many empty-turn nudges this intent has already received, capped at limit. Pointer: the harness holds a
	// value copy of steerHooks, so the count must be shared.
	nudges *atomic.Int64
	// limit is the cap on empty-turn nudges, resolved by Engine.emptyTurnNudgeLimit() from the "empty response retry
	// count" setting. <=0 = do not intervene (the user explicitly turned this layer off).
	limit int
	// label looks like "worker-1 · #42" and is only used for logging.
	label string
	// gate is the probe-without-write acceptance check. Nil disables it, which is what
	// existing tests and callers that do not wire counters keep.
	gate *writeGate
}

// Default number of nudges for an empty turn (reasoning only, no text and no tool call), kept in line with the SDK's
// built-in default (emptyResponseRetries in obsidra-sdk/llm/openai.go) — the two layers share one
// knob, so their behavior when unconfigured should match too. See Engine.emptyTurnNudgeLimit.
//
// Note this is a per-intent total, not a consecutive count: the harness's own stopHookActive
// already limits consecutive empty turns to one nudge — if the next round is still empty the Stop hook is not called again and the run
// ends; the quota only refreshes after a real tool round (obsidra-sdk/harness/query.go:534). So this
// gate stops the pathological "tool → empty → nudge → tool → empty" loop from burning through the intent budget.
const defaultEmptyTurnNudges = 2

// defaultProbedNoWriteNudges is how many times a worker that probed but persisted nothing is
// pushed to write its result down before it is allowed to settle empty. One nudge is often
// missed in a long context, two covers a model that misread the first; more would just burn
// the budget of a direction that genuinely found nothing.
const defaultProbedNoWriteNudges = 2

// emptyTurnNudge is the nudge injected for an empty turn.
//
// To the harness such a turn is a natural completion (stop_reason=end_turn with no tool_use), so none of the five
// LLM retry layers apply — it is not an error, the model just "finished thinking without acting". The SDK's empty-response retry cannot
// reach it either: it judges emptiness by "was any event yielded" and a reasoning delta is itself an event (obsidra-sdk/llm/openai.go's
// SEThinkingDelta), so thinking-only is not empty. Besides, that layer resends the whole prompt verbatim,
// and for an empty turn caused by the shape of the context, resending just makes the model think again. Here a nudge is appended instead, letting it
// continue with the reasoning it already produced; only a changed input gives it a reason to behave differently.
const emptyTurnNudge = "[empty-turn reminder] Your previous round only produced reasoning: no text reply and no tool call, " +
	"so that round produced nothing. Carry out the next step you just worked out: either call a tool or state your conclusion in text. Do not repeat the reasoning."

// isThinkingOnlyTurn reports whether the latest assistant turn produced neither
// text nor a tool call — i.e. the model spent the whole round thinking.
func isThinkingOnlyTurn(messages []llm.Message) bool {
	for i := len(messages) - 1; i >= 0; i-- {
		m := messages[i]
		if m.Role != llm.RoleAssistant {
			continue
		}
		return strings.TrimSpace(m.Text()) == "" && len(m.ToolUses()) == 0
	}
	return false
}

const (
	defaultStallProbeThreshold = 25
	defaultStallElapsed        = 10 * time.Minute
)

// writeGate reports whether a run did work but persisted nothing, and how many times it
// has already been nudged about it. It also tracks zero-write probe streaks so a
// stalling worker gets one automatic mid-run course correction instead of burning
// 50+ turns in a dead loop. Nil-safe: a nil gate disables both checks.
type writeGate struct {
	probed         *atomic.Bool // any non-write tool call happened
	wrote          *atomic.Bool // any tool that persists to the graph happened
	nudges         *atomic.Int64
	limit          int
	probeCount     *atomic.Int64
	stallNudged    *atomic.Bool
	stallThreshold int64
	startedAt      time.Time
	stallAfter     time.Duration
}

func newWriteGate(nudgeLimit int, stallProbes int64, stallAfter time.Duration) *writeGate {
	return &writeGate{
		probed:         new(atomic.Bool),
		wrote:          new(atomic.Bool),
		nudges:         new(atomic.Int64),
		limit:          nudgeLimit,
		probeCount:     new(atomic.Int64),
		stallNudged:    new(atomic.Bool),
		stallThreshold: stallProbes,
		startedAt:      time.Now(),
		stallAfter:     stallAfter,
	}
}

// writeTools are the tools whose whole purpose is to persist a result. Anything else the
// worker calls (Bash, WebFetch, MCP tools, traffic, search) is a probe: it cost budget
// without putting a fact, asset or finding in the graph.
var writeTools = map[string]bool{
	"report_finding": true, "record_fact": true, "insert_assets": true,
	"record_capability": true, "propose_hypothesis": true, "upsert_hypothesis": true, "record_chain_checkpoint": true,
	"record_coverage": true, "update_finding_escalation": true, "record_learning": true, "admit_learning": true,
	"capture_control":              true,
	"record_second_account_replay": true,
	"add_hint":                     true, "add_task_hint": true, "set_goals": true,
	"prove_goal": true, "goal_met": true, "add_task_scope": true,
	"bind_finding_traffic": true, "update_finding_report": true,
}

// stallExemptReadTools are read-only inspection and evidence-gathering tools.
// Blocking them on [auto stall check] prevents workers from reading screenshots,
// captured traffic, JS bundles, or prior worker traces needed to bank a fact.
var stallExemptReadTools = map[string]bool{
	"analyze_image": true, "list_assets": true, "list_untested_assets": true,
	"list_facts": true, "list_findings": true, "list_hypotheses": true, "list_capabilities": true,
	"get_worker_trace": true, "search_all_worker_traces": true,
	"get_worker_output": true, "get_task_graph": true, "graph_overview": true, "node_detail": true,
	"traffic_search": true, "traffic_get": true,
	"js_search": true, "js_list": true, "js_read": true,
	"SearchExtraTools": true, "Read": true, "LS": true, "Grep": true, "Glob": true,
	// Background-output reads, waits, and device diagnostics are not target
	// probes; blocking them on the stall check (task 84: TaskOutput, sleep,
	// mobile_doctor, js_read) prevented the worker from inspecting results.
	"TaskOutput": true, "sleep": true, "mobile_doctor": true,
}

// stallExempt reports whether a tool call is read-only inspection/analysis and
// therefore must not count toward—or be blocked by—the auto-stall probe check.
func (h steerHooks) stallExempt(name string, input []byte) bool {
	if stallExemptReadTools[name] {
		return true
	}
	return name == "Bash" && isLocalReadOnlyBash(input)
}

// InnerHooks exposes the underlying guard HookRunner without steerHooks' parent
// drainSteer/writeGate/probedNoWriteNudge state, so sub-probes can stay isolated.
func (h steerHooks) InnerHooks() harness.HookRunner { return h.inner }

func (h steerHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if msg, ok := h.drain(); ok {
		return true, "[planner live correction] " + msg +
			"\n(This is the planner's immediate instruction for this intent; the tool call was not executed, so adjust your next step accordingly. If it conflicts with what you were about to do, this wins.)", nil
	}
	if !writeTools[name] && !h.stallExempt(name, input) && h.gate != nil && h.gate.wrote != nil && !h.gate.wrote.Load() &&
		h.gate.probeCount != nil && h.gate.stallNudged != nil {
		hitProbes := h.gate.stallThreshold > 0 && h.gate.probeCount.Load() >= h.gate.stallThreshold
		hitTime := h.gate.stallAfter > 0 && !h.gate.startedAt.IsZero() && time.Since(h.gate.startedAt) >= h.gate.stallAfter
		if (hitProbes || hitTime) && h.gate.stallNudged.CompareAndSwap(false, true) {
			return true, "[auto stall check] You have executed many probes without persisting a fact, capability, hypothesis, or finding. Stop repeating similar probes: immediately bank any confirmed observation or Rung-1 lead via record_fact / record_capability / propose_hypothesis (or record_chain_checkpoint if blocked mid-chain), then either pivot to a genuinely different angle (HTTP method, content-type, auth role, or JS/API surface) or wrap up cleanly with a factual negative conclusion.", nil
		}
	}
	if h.inner != nil {
		return h.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

func (h steerHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.writeGateReady() {
		if writeTools[name] {
			if !isErr {
				h.gate.wrote.Store(true)
			}
		} else if !h.stallExempt(name, input) {
			h.gate.probed.Store(true)
			if h.gate.probeCount != nil {
				h.gate.probeCount.Add(1)
			}
		}
	}
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

// writeGateReady reports whether the acceptance gate is wired and enabled.
func (h steerHooks) writeGateReady() bool {
	return h.gate != nil && h.gate.probed != nil && h.gate.wrote != nil && h.gate.nudges != nil && h.gate.limit > 0
}

// Stop adds an empty-turn nudge on top of guard's existing semantics: when the model only produced reasoning, with neither text
// nor a tool call, the harness treats it as a natural completion and settles with an empty summary (query.go's
// ReasonCompleted + asst.Text()), leaving an unfinished intent cut off half way. In that case inject
// a nudge so the model carries on with the reasoning it already has.
func (h steerHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	var (
		prevent  bool
		blocking []string
		msg      string
	)
	if h.inner != nil {
		prevent, blocking, msg = h.inner.Stop(ctx, messages)
	}
	// inner already decided to hard-stop, or is injecting its own nudge → respect it and do not stack another.
	// limit<=0 = the user set the "empty response retry count" to -1, explicitly turning this layer off.
	if prevent || len(blocking) > 0 || h.nudges == nil || h.limit <= 0 || !isThinkingOnlyTurn(messages) {
		// The empty-turn layer did not intervene; before this run settles, check that it
		// produced something. A worker that spent the whole budget on probes and wrote
		// nothing ends as "completed" otherwise, and the next round cannot use any of it.
		if !prevent && len(blocking) == 0 && h.writeGateReady() && h.gate.probed.Load() && !h.gate.wrote.Load() {
			n := h.gate.nudges.Add(1)
			if n > int64(h.gate.limit) {
				log.Printf("[work %s] stopped after probing without writing anything (nudge cap %d reached), allowing settlement with zero writes", h.label, h.gate.limit)
				return prevent, blocking, msg
			}
			log.Printf("[work %s] stopped after probing without writing anything, injecting the acceptance nudge (%d/%d)", h.label, n, h.gate.limit)
			return false, []string{probedNoWriteNudge}, ""
		}
		return prevent, blocking, msg
	}
	n := h.nudges.Add(1)
	if n > int64(h.limit) {
		log.Printf("[work %s] empty turn (reasoning only, no text, no tools) hit the nudge cap %d, allowing settlement", h.label, h.limit)
		return prevent, blocking, msg
	}
	log.Printf("[work %s] empty turn (reasoning only, no text, no tools), injecting a nudge (%d/%d)", h.label, n, h.limit)
	return false, []string{emptyTurnNudge}, ""
}

// defaultKillGrace is how long a worker gets to bank what it already found after
// the planner's kill_work before its context is cancelled. The notice is queued
// like a steer message: the next tool call is refused and the model reads it, so
// one record_fact turn is usually enough. 90s covers a slow model turn.
const defaultKillGrace = 90 * time.Second

// killWorkWrapUpNotice is injected as a live correction when the planner calls
// kill_work: the worker is asked to write its partial observations down before it
// is stopped (a worker that ran 16 turns / 6m18s was killed mid-sweep and left no
// fact behind).
const killWorkWrapUpNotice = "The Planner is terminating this intent (kill_work). Stop probing now and do not start any new request. Before this intent stops, write down what you have already found or observed as facts with record_fact — partial results, confirmed negatives, endpoints or parameters discovered, and anything a follow-up should know — then end the intent with a short conclusion. Your next tool call is refused with this notice; after you write the facts the run will stop."

// KillWork asks the running work of intentID to stop (planner's kill_work tool).
// The worker is first given a short grace to report: the wrap-up notice is queued
// as a live correction (the next tool call is refused and the model reads it), so
// it can record_fact what it already found. If the work is still running after
// killGrace its context is cancelled with AbortKilledByPlanner; if it finishes on
// its own the timer is a no-op. A second call while terminating is a no-op.
func (e *Engine) KillWork(intentID int64) error {
	e.workMu.Lock()
	run := e.work[intentID]
	if run == nil {
		e.workMu.Unlock()
		return fmt.Errorf("%w: intent %d has no running work right now (it may have finished or not been claimed)", agent.ErrWorkNotRunning, intentID)
	}
	if run.killing {
		e.workMu.Unlock()
		return nil
	}
	run.killing = true
	grace := e.killGrace
	if grace <= 0 {
		grace = defaultKillGrace
	}
	e.workMu.Unlock()
	e.steerMu.Lock()
	if len(e.steerBox[intentID]) < maxSteersPerIntent {
		e.steerBox[intentID] = append(e.steerBox[intentID], killWorkWrapUpNotice)
	}
	e.steerMu.Unlock()
	time.AfterFunc(grace, func() {
		e.workMu.Lock()
		same := e.work[intentID] == run
		e.workMu.Unlock()
		if same {
			run.cancel(agent.AbortKilledByPlanner)
		}
	})
	return nil
}

// Broadcaster exposes the engine's live activity pub/sub (used by the SSE handler).
func (e *Engine) Broadcaster() *Broadcaster { return e.bc }

// emitActivity persists one captured step AND fans it out to live subscribers,
// from a single point so storage and the SSE stream never diverge.
func (e *Engine) emitActivity(t *Task, r db.Activity) db.Activity {
	id, err := e.appendActivity(t, r)
	if err != nil {
		// NO LONGER SILENT: dropping a record breaks command↔result pairing in the
		// trace — a tool_use whose tool_result was lost shows as "running" forever, and
		// a lost 'result'/'round' record leaves the session with no summary ("no summary").
		// Everything needed to analyze the root cause goes into ONE error-level line: reason class,
		// summary preview, running drop count for this task, and — on the FK case — a
		// live probe of WHY the parent exploration is unreachable.
		n := e.bumpDrop(t.ID)
		diag := ""
		// On the FK-parent failure (23503) probe the live DB so the log records WHY the
		// exploration is unreachable (row gone / wrong expID) instead of just that it is.
		if isFKViolation(err) {
			storeID := t.Store.ID()
			if exists, refs, maxID, dErr := e.m.pg.ExplorationDiag(storeID); dErr != nil {
				diag = fmt.Sprintf(" | FK diagnostic query failed (store.expID=%d task.ExpID=%d): %v", storeID, t.ExpID, dErr)
			} else {
				diag = fmt.Sprintf(" | FK diagnostic: store.expID=%d task.ExpID=%d exploration exists=%v tasks referencing it=%d MAX(exploration.id)=%d",
					storeID, t.ExpID, exists, refs, maxID)
			}
		}
		log.Printf("[activity] task %s dropping activity record (#%d for this task so far) worker=%s kind=%s tool=%s tuid=%s reason=%s summary=%q: %v%s",
			t.ID, n, r.Worker, r.Kind, r.Tool, r.ToolUseID, dropReason(err), preview(r.Summary, 80), err, diag)
		e.touch(t.ID)
		return r
	}
	r.ID = id
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now()
	}
	e.bc.Publish(t.ID, r)
	e.touch(t.ID)
	return r
}

// appendActivity persists one activity row, retrying briefly on write failure.
// Concurrent planner + worker inserts into the same exploration's activity log
// occasionally fail; a couple of quick retries recover most. Crucially, every
// failure is now LOGGED (it used to be swallowed by an `if err == nil`), so the
// underlying DB error is finally visible for diagnosis.
func (e *Engine) appendActivity(t *Task, r db.Activity) (int64, error) {
	var id int64
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		if id, err = t.Store.AppendActivity(r); err == nil {
			if attempt > 1 {
				log.Printf("[activity] task %s write succeeded on retry %d (worker=%s kind=%s tool=%s)",
					t.ID, attempt, r.Worker, r.Kind, r.Tool)
			}
			return id, nil
		}
		log.Printf("[activity] task %s write failed (attempt %d/3, worker=%s kind=%s tool=%s expID=%d): %v",
			t.ID, attempt, r.Worker, r.Kind, r.Tool, t.Store.ID(), err)
		time.Sleep(time.Duration(attempt) * 25 * time.Millisecond)
	}
	return 0, err
}

// SetReadiness wires the global "an LLM provider is configured" predicate (read by
// Ready() / the llm_configured indicator). Called once at startup.
func (e *Engine) SetReadiness(fn func() bool) { e.readiness = fn }

// SetAgentResolver installs a per-task planner/worker resolver (wired by the server).
// Called once at startup before any task loop runs, so no lock is needed on reads.
func (e *Engine) SetAgentResolver(fn func(t *Task) (*agent.Planner, *agent.Worker)) {
	e.resolve = fn
	e.resolveAuthoritative = false
}

// SetAuthoritativeAgentResolver installs a resolver whose nil result must not
// fall through to the global provider. Task-level failover chains use this so a
// fully exhausted chain cannot silently bypass its configured boundary.
func (e *Engine) SetAuthoritativeAgentResolver(fn func(t *Task) (*agent.Planner, *agent.Worker)) {
	e.resolve = fn
	e.resolveAuthoritative = true
}

// snapshotFor returns the planner/worker a task should run on, from the task-router
// resolver. nil,nil means the task is deliberately unavailable (e.g. an exhausted
// failover chain); there is no global-pair fallback.
func (e *Engine) snapshotFor(t *Task) (*agent.Planner, *agent.Worker) {
	if e.resolve != nil {
		p, w := e.resolve(t)
		if (p != nil && w != nil) || e.resolveAuthoritative {
			return p, w
		}
	}
	return nil, nil
}

// Ready reports whether a global LLM provider is configured (via the readiness
// predicate wired at startup).
func (e *Engine) Ready() bool {
	return e.readiness != nil && e.readiness()
}

// ReadyFor reports whether a specific task can resolve a planner/worker pair.
// An explicit task profile chain can be runnable even when no global default
// provider is configured, so task status must not rely on Ready alone.
func (e *Engine) ReadyFor(t *Task) bool {
	p, w := e.snapshotFor(t)
	return p != nil && w != nil
}

// Run starts the planner loop + N worker loops for a task. The loops always run
// but no-op until an LLM is configured (so a task created while idle picks up
// automatically once LLM is set from the UI).
func (e *Engine) Run(ctx context.Context, t *Task) {
	e.rememberRootCtx(ctx)
	workers := e.m.Workers()
	e.deleteMu.RLock()
	if e.IsDeleting(t.ID) {
		e.deleteMu.RUnlock()
		return
	}
	if _, loaded := e.started.LoadOrStore(t.ID, true); loaded {
		e.deleteMu.RUnlock()
		t.Notify() // already running — just nudge a planning round
		return
	}
	rt := e.registerTaskRoutines(ctx, t.ID, 2+workers)
	e.deleteMu.RUnlock()
	e.touch(t.ID)
	runTaskRoutine(rt, func(loopCtx context.Context) { e.plannerLoop(loopCtx, t) })
	// The claim reaper runs on its own ticker: the in-loop reaper only fires on an
	// idle worker tick, so a task whose workers are all wedged keeps phantom
	// 'running' intents forever (that is how task 498 stalled with CPU spinning).
	runTaskRoutine(rt, func(loopCtx context.Context) { e.reaperLoop(loopCtx, t) })
	for i := 0; i < workers; i++ {
		name := fmt.Sprintf("work#%d", i+1)
		runTaskRoutine(rt, func(loopCtx context.Context) { e.workerLoop(loopCtx, t, name) })
	}
	e.startDeadlineCoordinator(ctx, t) // task-level timeout timer (only when timeout>0; deduped)
	e.startTargetStateMonitor(ctx, t)  // target epoch/reset detection (deduped)
	e.startNoResultCoordinator(ctx, t) // idle-findings checkpoint (only when configured; deduped)
	// Only kick the first planning round when there is no active intent at all (open+running). For a task with a seed intent the seed is already
	// open, or a worker started above already claimed it and made it running — both count as "there is work", so always skip
	// the first planner round; the worker claims the seed intent and starts immediately, and planner is woken by NotifyDone/heartbeat afterwards.
	// ⚠️ Do not use Frontier (it counts open only): claiming (open→running) races with this check and would kick by mistake.
	// After an automatic restart only running intents may remain, which should be skipped as well.
	if has, _ := t.Store.HasActiveIntent(); !has {
		t.Notify() // kick the first planning round (acted on once LLM is ready)
	}
}

// plannerHeartbeatInterval resolves the task's planner heartbeat interval. db.CreateTask already normalizes
// it (anything below 600 is raised to 600); this is a second guard against abnormal in-memory values.
func plannerHeartbeatInterval(t *Task) time.Duration {
	sec := t.PlanHeartbeatSeconds
	if sec < db.MinPlanHeartbeatSeconds { // floor = default = 600 (10min)
		sec = db.MinPlanHeartbeatSeconds
	}
	return time.Duration(sec) * time.Second
}

// resetPlannerTimer safely re-arms a possibly fired Timer (the standard Stop→drain→Reset pattern).
func resetPlannerTimer(timer *time.Timer, d time.Duration) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	timer.Reset(d)
}

// generatingActivity records that a model turn started. One record, not a pulse: the UI derives
// elapsed time from its timestamp, and a synchronous planner round can take many minutes.
func generatingActivity(agent, label string) db.Activity {
	return db.Activity{Worker: agent, Kind: "generating", Summary: label + " — model call in progress"}
}

// Planner resilience tunables. A planner model error used to be log-only and
// wait for the 600s heartbeat (a single 409/5xx cost up to 10 minutes of dead
// time); a stalled round (empty frontier, open goals, nothing dispatched) was
// only noted while its note claimed a forced re-wake that did not exist.
// Both now schedule a bounded fast re-wake through the task's notify channel.
const (
	plannerErrorRetryBase = 5 * time.Second
	plannerStallReWake    = 20 * time.Second
	plannerMaxFastRetries = 3
)

func (e *Engine) plannerLoop(ctx context.Context, t *Task) {
	interval := plannerHeartbeatInterval(t)
	// The heartbeat timer is armed at the loop entry, i.e. timed from task start: even for a seed task that skipped the first planner round
	// (a non-empty frontier in Run means no first kick) blocking here, the heartbeat still fires at "task start + interval"
	// for the first planning round. Every later wake-up (edge/heartbeat) re-arms it = the time since any last planning trigger.
	heartbeat := time.NewTimer(interval)
	defer heartbeat.Stop()

	plannerErrStreak, stallStreak := 0, 0
	// scheduleReWake asks the planner loop to run one more round after delay.
	// It goes through t.notify so the normal debounce/guards still apply, and
	// re-checks terminal/deleting state so a scheduled wake cannot resurrect a
	// finished task.
	scheduleReWake := func(delay time.Duration, why string) {
		time.AfterFunc(delay, func() {
			if e.IsDeleting(t.ID) || isTerminalStatus(t.lifecycleSnapshot().Status) {
				return
			}
			log.Printf("[planner] task %s: %s; re-waking planner in %s", t.ID, why, delay)
			t.Notify()
		})
	}

	// runRound runs one planning round (with debounce merging + the guards). src only distinguishes the trigger source in logs.
	runRound := func(src string) {
		// debounce: coalesce a burst of changes into one planning round
		timer := time.NewTimer(e.debounce)
	drain:
		for {
			select {
			case <-t.notify:
			case <-timer.C:
				break drain
			}
		}
		// Pause/delete are in-memory checks: evaluate them before the
		// DB-backed resolver so a paused task never queries agents just to
		// discover it should not plan.
		if e.IsPaused(t.ID) {
			return // user-paused: don't plan
		}
		if e.IsDeleting(t.ID) {
			return
		}
		planner, _ := e.snapshotFor(t)
		if planner == nil {
			return // idle until LLM configured
		}
		// terminal task (goals all met → done, or failed): the run is over. A
		// resume/nudge — e.g. auto-resume of the active task on restart — must NOT
		// re-plan (it would burn an LLM round and re-confirm a settled result).
		if isTerminalStatus(t.lifecycleSnapshot().Status) {
			return
		}
		// Task-level timeout settlement in progress: drop ordinary wake-ups — worker write-back on settlement and Resume's Notify no longer
		// trigger a normal planning round; the final round is driven directly by the coordinator (settleTask), not through here.
		if e.isSettling(t.ID) {
			return
		}
		// goalless (manual direct dispatch) branch: planner does not run when the task has no open goals — if it did, it would re-judge
		// met→cancelExec and kill the intents the user dispatched directly via the main agent. Completion is decided by the frontier instead:
		// if open/running intents remain → stay running and wait silently; if the frontier is drained → settle as done.
		// The whole path is pure Go, triggers no LLM call and writes no planning-round marker.
		if open, err := t.Store.HasOpenGoal(); err == nil && !open {
			t.drainTriggers() // drop accumulated done/finding triggers so they do not grow unbounded in long goalless sessions
			if active, err := t.Store.HasActiveIntent(); err == nil && !active {
				// Frontier drained with no intent running → settle. Use the Guarded variant for the CAS so it does not tread on concurrent
				// pause/delete/timeout settlement state transitions.
				if won, err := e.m.SetTaskStatusGuarded(t.ID, "done"); err != nil {
					log.Printf("[goalless] task %s failed to settle as done: %v", t.ID, err)
				} else if won {
					e.recordSettlementReview(ctx, t.ID)
					e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
						Summary: "All goals reached, directly dispatched intents finished, task complete"})
					e.m.finishTerminalAppSnapshot(t.ID, "task completed: no active intents")
				}
			}
			return // the goalless branch never enters planner.Plan
		}
		if !e.beginTaskOperation(t.ID) {
			return
		}
		defer e.decInflight(t.ID)
		e.stampFirstRun(t) // first real planning → stamp first_run_at + compute the deadline (timeout tasks only)
		e.touch(t.ID)
		emit := func(r db.Activity) { e.emitActivity(t, r) }
		ectx := e.clockCtx(e.execContextFor(ctx, t.ID), t, false) // cancellable by Pause; carries the task deadline
		if ectx.Err() != nil || e.IsDeleting(t.ID) {
			return
		}
		log.Printf("[planner] task %s planning… (triggered by %s)", t.ID, src)
		// round marker: each Plan() is one planner round; emit a boundary so the
		// UI can separate rounds in the transcript (kind='round').
		e.emitActivity(t, db.Activity{Worker: "planner", Kind: "round",
			Summary: fmt.Sprintf("Planning round %d", e.nextPlannerRound(t.ID))})
		// what fired this round (worker done / finding; may be several — debounce
		// coalesces a burst; empty for time/heartbeat wakes).
		triggers := t.drainTriggers()
		taskIDInt, _ := strconv.ParseInt(t.ID, 10, 64)
		e.BeginLLMCall(t.ID)
		e.emitActivity(t, generatingActivity("planner", "Planning round"))
		met, reason, err := planner.Plan(ectx, taskIDInt, e.m.assets, t.Store, t.goalText(), triggers, emit)
		e.EndLLMCall(t.ID)
		// Persist this round's rationale as the handoff for the next round (or a
		// restarted task / failover profile). Best effort, like the review record.
		if err == nil {
			if herr := t.Store.SavePlannerHandoff(clipHandoff(reason)); herr != nil {
				log.Printf("[planner] task %s failed to save handoff: %v", t.ID, herr)
			}
		}
		switch {
		case err != nil && ectx.Err() == nil:
			log.Printf("[planner] task %s planning failed: %v", t.ID, err)
			plannerErrStreak++
			if plannerErrStreak <= plannerMaxFastRetries {
				scheduleReWake(plannerErrorRetryBase<<(plannerErrStreak-1), fmt.Sprintf("planner model error (%d/%d)", plannerErrStreak, plannerMaxFastRetries))
			}
		case met:
			plannerErrStreak, stallStreak = 0, 0
			log.Printf("[planner] task %s judged the goals reached: %s", t.ID, reason)
			// All goals reached → persist the task state as done via first-terminal-writer CAS
			// so a concurrent timeout settlement is never overwritten.
			if won, err := e.m.SetTaskStatusGuarded(t.ID, "done"); err != nil {
				log.Printf("[planner] task %s failed to persist completion: %v", t.ID, err)
			} else if won {
				e.recordSettlementReview(ctx, t.ID)
				// The last-goal proof no longer waits for the frontier to drain, so
				// queued (never claimed) directions would otherwise stay open on a
				// terminal task; stop them with an explicit reason.
				e.cancelExec(t.ID, agent.AbortGoalMet)
				e.m.finishTerminalAppSnapshot(t.ID, "task completed: all goals proven")
			}
		default:
			plannerErrStreak = 0
			if strings.Contains(reason, agent.PlannerStallMarker) {
				stallStreak++
				if stallStreak <= plannerMaxFastRetries {
					scheduleReWake(plannerStallReWake, fmt.Sprintf("planner stall (%d/%d)", stallStreak, plannerMaxFastRetries))
				}
			} else {
				stallStreak = 0
			}
			log.Printf("[planner] task %s planning finished", t.ID)
		}
		e.touch(t.ID)
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-t.notify:
			runRound("edge") // worker finished / finding / kill / resume / first seed round
		case <-heartbeat.C:
			// Periodic fallback: deadlock backstop + wake up to supervise in-flight workers (steer/kill) + periodic re-check.
			runRound("heartbeat")
		}
		// Re-arm the heartbeat after every wake-up (edge or heartbeat): any planning trigger restarts this idle timer.
		resetPlannerTimer(heartbeat, interval)
	}
}

func (e *Engine) workerLoop(ctx context.Context, t *Task, name string) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		// Pause and delete are in-memory checks and must run before snapshotFor:
		// the production resolver is DB-backed (taskRuntimeAvailable ->
		// agentBindingProvider -> effectiveProfileForAgent -> GetAgentByKey), so
		// resolving first made every paused worker goroutine query the agents
		// table once a second while it only needed to sleep.
		if e.IsPaused(t.ID) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue // user-paused: don't claim/execute intents
		}
		if e.IsDeleting(t.ID) {
			return
		}
		_, worker := e.snapshotFor(t)
		if worker == nil {
			if sleepCtx(ctx, 1500*time.Millisecond) {
				return
			}
			continue
		}
		if e.isSettling(t.ID) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue // task timeout settlement in progress: claim no new intents (running ones settle themselves, the coordinator waits for the drain)
		}
		if isTerminalStatus(e.m.TaskStatus(t.ID)) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue // task already terminal (done/failed/timeout): stop claiming leftover intents, do not spin on the frontier after completion
		}
		if !e.beginTaskOperation(t.ID) {
			return
		}
		claimed := e.runWorkerStep(ctx, t, name, worker)
		e.decInflight(t.ID)
		if !claimed && sleepCtx(ctx, 800*time.Millisecond) {
			return
		}
	}
}

// runWorkerStep claims one intent from the frontier and fully settles it via
// runIntent. Returns false when nothing was claimable. The pool worker loop is its
// only caller.
func (e *Engine) runWorkerStep(ctx context.Context, t *Task, name string, worker *agent.Worker) bool {
	intent, claimToken := e.claimNext(t, name)
	if intent == nil {
		// Nothing claimable. A crashed run's phantom claim is exactly what makes the
		// frontier look empty, so reap expired leases here on a slow cadence.
		if e.reapDue(t.ID) {
			e.reclaimStaleIntents(t)
		}
		return false
	}
	log.Printf("[worker %s] task %s claimed intent #%d", name, t.ID, intent.ID)
	return e.runIntent(ctx, t, name, worker, intent, "", "", claimToken)
}

// runIntent executes and fully settles one already-claimed (state=running) intent.
// Both the pool worker loop (via runWorkerStep) and the human-message handler (via
// runDetachedIntent, a dedicated goroutine outside the worker pool) call it, so the
// execute/retry/state-write logic lives in exactly one place. A non-empty message
// is injected as this turn's input through ExecuteWithMessage; requestID keys the
// transcript marker that dedups re-injection across model_error retries. The caller
// must already hold one task-operation admission for the whole sequence so a delete
// cannot observe quiescence between the LLM return and the final DB writes.
// terminalBlockedReason returns the persisted reason for an exhausted/blocked
// terminal state, so the planner can distinguish a spent run budget, a step cap,
// and a run error instead of seeing an empty reason (48 exhausted intents in one
// 3h run had no reason).
func terminalBlockedReason(state string, reason harness.TerminalReason) string {
	switch state {
	case "blocked":
		return db.IntentBlockedRunError
	case "exhausted":
		switch reason {
		case harness.ReasonTimeout:
			return db.IntentBlockedTimeBudget
		case harness.ReasonMaxTurns:
			return db.IntentBlockedStepCap
		}
	}
	return ""
}

func (e *Engine) runIntent(ctx context.Context, t *Task, name string, worker *agent.Worker, intent *db.Node, requestID, message, claimToken string) bool {
	hasChatMessage := message != ""
	e.stampFirstRun(t) // first real execution → stamp first_run_at + compute the deadline (timeout tasks only)
	e.touch(t.ID)
	emit := func(r db.Activity) { e.emitActivity(t, r) }
	ectx := e.clockCtx(e.execContextFor(ctx, t.ID), t, false) // cancellable by Pause; carries the task deadline
	if ectx.Err() != nil || e.IsDeleting(t.ID) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "open", claimToken); err != nil {
			log.Printf("[worker %s] task %s intent #%d failed to roll back the claim: %v", name, t.ID, intent.ID, err)
		}
		return true
	}
	stopHeartbeat := e.startIntentHeartbeat(t.ID, t, intent.ID, claimToken)
	defer stopHeartbeat()
	// per-work child context so the planner's kill_work can stop just this work.
	workCtx, workCancel := context.WithCancelCause(ectx)
	e.registerWork(intent.ID, workCancel)
	// wrap the guard hooks so steer_work can inject a mid-run course-correction
	// for THIS intent (drained before the worker's next tool call).
	iid := intent.ID
	taskEmit := func(a db.Activity) {
		nid := iid
		a.NodeID, a.Worker = &nid, name
		emit(a)
	}
	label := fmt.Sprintf("%s · #%d", name, iid)
	workCtx = intercept.WithTaskContext(workCtx, t.ID, label, taskEmit)
	workCtx = egress.WithTaskKey(workCtx, "task:"+t.ID)
	workCtx = agent.WithWorkerNotify(workCtx, t.Notify, t.NotifyHint)
	// nudges is deliberately created outside the model_error retry loop: the empty-turn cap is a total for this intent,
	// and a retry round must not reset the quota.
	hooks := steerHooks{
		inner:  t.Guard.Hooks(),
		drain:  func() (string, bool) { return e.drainSteer(iid) },
		nudges: &atomic.Int64{},
		limit:  e.emptyTurnNudgeLimit(),
		gate:   newWriteGate(defaultProbedNoWriteNudges, defaultStallProbeThreshold, defaultStallElapsed),
		label:  label,
	}
	wTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
	e.BeginLLMCall(t.ID)
	var reason harness.TerminalReason
	var wrote agent.WriteCounts
	var err error
	if hasChatMessage {
		reason, wrote, err = worker.ExecuteWithMessage(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding, requestID, message)
	} else {
		reason, wrote, err = worker.Execute(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding)
	}
	e.EndLLMCall(t.ID)
	// model_error settlement → retry a few extra times (wait out the backoff, then try again). Retry only while the intent still belongs to this work and the task
	// is not paused/stopped/cancelled [and has not entered settlement]; otherwise yield to the matching branch (no retry during
	// settlement, so the backoff does not eat into other workers' graceful settlement window).
	maxRetries, retryBackoff := e.modelErrorRetryPolicy()
	for attempt := 1; attempt <= maxRetries &&
		retryableWorkerModelError(reason, err) &&
		workCtx.Err() == nil && ectx.Err() == nil && !e.IsPaused(t.ID) && !e.isSettling(t.ID); attempt++ {
		log.Printf("[worker %s] task %s intent #%d settled as model_error, retrying in %v (%d/%d)",
			name, t.ID, intent.ID, retryBackoff, attempt, maxRetries)
		if sleepCtx(workCtx, retryBackoff) {
			break // cancelled during the backoff (stop/pause) → leave it to the branch below
		}
		e.BeginLLMCall(t.ID)
		if hasChatMessage {
			reason, wrote, err = worker.ExecuteWithMessage(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding, requestID, message)
		} else {
			reason, wrote, err = worker.Execute(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding)
		}
		e.EndLLMCall(t.ID)
	}
	// Capture kill state before detachWork cancels workCtx. kill = this work's
	// ctx was cancelled (planner kill_work) while the TASK ctx kept running; a
	// pause cancels the task ctx (ectx) instead. Checking workCtx.Err() AFTER
	// unregister would always be true (unregister cancels it) → every completed
	// work would be wrongly marked stopped.
	workCause := context.Cause(workCtx)
	killed := workCtx.Err() != nil && ectx.Err() == nil
	action, completeWork := e.detachWork(intent.ID)
	// A caller may stop waiting and release its in-memory reservation before the
	// agent honors cancellation. The named context cause remains authoritative and
	// still settles the stopped run into a recoverable state.
	if action == "" {
		switch {
		case errors.Is(workCause, agent.AbortWorkPausedByUser):
			action = "pause"
		case errors.Is(workCause, agent.AbortWorkCancelledByUser):
			action = "cancel"
		}
	}
	var controlErr error
	defer func() { completeWork(controlErr) }()
	if action == "pause" {
		controlErr = transitionIntentState(t.Store, intent.ID, "running", "paused", claimToken)
		if controlErr != nil {
			log.Printf("[worker %s] task %s intent #%d failed to persist the paused state: %v", name, t.ID, intent.ID, controlErr)
			return true
		}
		log.Printf("[worker %s] task %s intent #%d paused", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true
	}
	if action == "cancel" {
		// Park the stopped run in paused before handing cleanup to the API. If the
		// request disconnects after cancellation, the intent remains recoverable and
		// a later cancel can finish cleanup instead of leaving a phantom running row.
		controlErr = transitionIntentState(t.Store, intent.ID, "running", "paused", claimToken)
		if controlErr != nil {
			log.Printf("[worker %s] task %s intent #%d failed to persist the cancel fence: %v", name, t.ID, intent.ID, controlErr)
			return true
		}
		log.Printf("[worker %s] task %s intent #%d stopped, waiting for cancel cleanup", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true
	}
	// if a pause cancelled this run mid-flight, return the intent to the frontier
	// so it is re-claimed on resume — the worker will resume the prior LLM
	// conversation from its transcript instead of restarting from scratch.
	if ectx.Err() != nil && taskExecutionPaused(context.Cause(ectx)) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "open", claimToken); err != nil {
			log.Printf("[worker %s] task %s intent #%d failed to roll back on task pause: %v", name, t.ID, intent.ID, err)
		}
		return true
	}
	// The task timeout settlement's hard-backstop cancel (neither pause nor kill) cancelled this run → record it as exhausted (already settled),
	// do not mislabel it blocked. At that point the worker has usually already written its result back during settlement.
	if ectx.Err() != nil && e.isSettling(t.ID) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "exhausted", claimToken); err != nil {
			log.Printf("[worker %s] task %s intent #%d failed to persist the timeout-settled state: %v", name, t.ID, intent.ID, err)
		}
		log.Printf("[worker %s] task %s intent #%d ended because the task timed out (exhausted), wrote back %s", name, t.ID, intent.ID, wrote)
		e.touch(t.ID)
		return true
	}
	// Task judged complete (done via the normal path) → cancelExec above cancelled this run. The intent result no longer matters,
	// so mark it stopped (not blocked) and do not pollute a completed task's intent states.
	if ectx.Err() != nil && isTerminalStatus(e.m.TaskStatus(t.ID)) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "stopped", claimToken); err != nil {
			log.Printf("[worker %s] task %s intent #%d failed to persist the stopped state: %v", name, t.ID, intent.ID, err)
		}
		log.Printf("[worker %s] task %s intent #%d cancelled because the task completed (stopped)", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true
	}
	// killed by the planner: mark stopped (don't write back results, don't auto-reclaim).
	if killed {
		if err := transitionIntentState(t.Store, intent.ID, "running", "stopped", claimToken); err != nil {
			log.Printf("[worker %s] task %s intent #%d failed to persist the planner stop: %v", name, t.ID, intent.ID, err)
		}
		log.Printf("[worker %s] task %s intent #%d terminated (stopped)", name, t.ID, intent.ID)
		e.touch(t.ID)
		t.Notify()
		return true
	}
	// Backend shutdown (SIGTERM) cancels the engine context mid-run without pausing,
	// killing or settling the task. The direction was not finished, so put it back on
	// the frontier: marking it blocked made the planner spend a round diagnosing a
	// "dead end" that was only our own restart.
	if ectx.Err() != nil && !e.IsDeleting(t.ID) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "open", claimToken); err != nil {
			log.Printf("[worker %s] task %s intent #%d failed to requeue on shutdown: %v", name, t.ID, intent.ID, err)
		}
		log.Printf("[worker %s] task %s intent #%d requeued on backend shutdown", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true
	}
	if err != nil {
		log.Printf("[worker %s] intent %d: %v", name, intent.ID, err)
	}
	// Provider outages are external and transient. Marking the intent blocked says
	// "tried and dead" to the planner, which is what lost the whole outage hour in
	// task 496. Return it to the frontier once instead (the marker prevents a spin).
	if n, gerr := t.Store.GetNode(intent.ID); gerr == nil && shouldRequeueModelError(reason, err, n) {
		if rerr := transitionIntentState(t.Store, intent.ID, "running", "open", claimToken); rerr == nil {
			_ = t.Store.SetIntentTerminalReason(intent.ID, modelErrorRequeueMarker)
			log.Printf("[worker %s] task %s intent #%d settled as model_error; requeued instead of blocked", name, t.ID, intent.ID)
			e.touch(t.ID)
			t.Notify()
			return true
		}
	}
	// terminal dispatch: hitting the step cap ≠ done. max_turns→exhausted (so the planner knows this direction
	// was tried but not really finished and needs another angle, rather than being treated as covered and skipped forever); error→blocked; normal→done.
	state := "done"
	terminalReason := ""
	switch {
	case err != nil:
		state = "blocked"
		terminalReason = terminalBlockedReason(state, reason)
	case writeGateFailed(reason, wrote, hooks.gate):
		// A run that was pushed to write something down and still wrote nothing did not
		// cover its intent. Calling that "done" is what let a direction look explored
		// while the graph gained nothing, so it settles as exhausted and the planner is
		// told the direction was tried and produced no result.
		state = "exhausted"
		log.Printf("[worker %s] intent %d probed but wrote nothing after %d nudges (exhausted)", name, intent.ID, hooks.gate.nudges.Load())
		terminalReason = db.IntentBlockedNoWrite
	case reason == harness.ReasonMaxTurns:
		state = "exhausted"
		terminalReason = terminalBlockedReason(state, reason)
		log.Printf("[worker %s] intent %d hit the step cap (exhausted), wrote back %s", name, intent.ID, wrote)
	case reason == harness.ReasonTimeout:
		state = "exhausted"
		terminalReason = terminalBlockedReason(state, reason)
		log.Printf("[worker %s] intent %d timed out (exhausted), wrote back %s after settlement", name, intent.ID, wrote)
	}
	// SV-10: hunt memory records what THIS worker's settlement proved. Only
	// record the outcome when our own terminal transition actually won the
	// CAS; if the lease was reclaimed and another owner settled the intent,
	// recording "failure" here poisons later tasks' priors with a direction
	// this worker never got to finish.
	settled := false
	if state == "blocked" && isTaskLLMChainExhausted(err) {
		// The LLM chain is exhausted: that path revokes the intent by assigning the
		// blocked state directly (no compare-and-set expected of a running intent).
		if reasonErr := t.Store.SettleIntentClaimBlocked(intent.ID, claimToken, db.IntentBlockedLLMQuota); reasonErr != nil {
			log.Printf("[worker %s] task %s intent #%d failed to persist blocked state (LLM quota): %v", name, t.ID, intent.ID, reasonErr)
		} else {
			settled = true
		}
	} else if stateErr := settleIntentTerminal(t.Store, intent.ID, state, terminalReason, claimToken); stateErr != nil {
		log.Printf("[worker %s] task %s intent #%d failed to persist terminal state %s: %v", name, t.ID, intent.ID, state, stateErr)
	} else {
		settled = true
	}
	if shouldRecordHuntOutcome(settled, state, wrote) {
		e.rememberIntentOutcome(t, intent, state, wrote)
	}
	log.Printf("[worker %s] task %s intent #%d finished: %s (wrote back %s)", name, t.ID, intent.ID, state, wrote)
	e.touch(t.ID)
	t.NotifyDone(intent.ID) // results changed the graph -> wake the planner (with the just-finished intent id)
	return true
}

// runDetachedIntent runs one paused intent OUTSIDE the worker pool in its own
// goroutine — the human-message path. It transitions the intent paused->running
// itself (never through 'open'), so the pool, which only claims 'open', can never
// race it; the "at most one run per intent" invariant still holds because winning
// the CAS is the sole entry and work[intentID] was cleared when the pause settled.
// Because it does not compete for a frontier slot, a user message continues the
// worker immediately even when all pool slots are busy (mirroring how the
// main-agent chat handler starts its run directly). The spawned goroutine owns one
// task-operation admission for the whole run and roots its context at ctx (pass the
// server root, never the HTTP request, so a disconnect cannot strand the run while
// task pause/delete/shutdown still stops it). Returns an error if the run could not
// be started; the intent is left untouched in that case.
// claimPausedIntentForChat atomically transitions a paused intent to running
// under owner='chat' with a fresh unclaim token (db.ClaimPausedIntentToken),
// so startIntentHeartbeat fences by token and reaperLoop cannot reclaim an
// active chat intent. Returns "" when the intent is no longer paused.
func claimPausedIntentForChat(store *db.ExplorationStore, intentID int64) (string, error) {
	if store == nil {
		return "", fmt.Errorf("exploration store unavailable")
	}
	return store.ClaimPausedIntentToken(intentID, "chat")
}

func (e *Engine) runDetachedIntent(ctx context.Context, t *Task, intentID int64, requestID, message, agentMessage string) error {
	if !e.beginTaskOperation(t.ID) {
		return fmt.Errorf("task is being deleted")
	}
	release := true
	defer func() {
		if release {
			e.decInflight(t.ID)
		}
	}()
	_, worker := e.snapshotFor(t)
	if worker == nil {
		return fmt.Errorf("worker is not ready yet")
	}
	node, err := t.Store.GetNode(intentID)
	if err != nil {
		return err
	}
	if node == nil || node.Kind != db.KindIntent {
		return fmt.Errorf("intent not found")
	}
	claimToken, err := claimPausedIntentForChat(t.Store, intentID)
	if err != nil {
		return err
	}
	if claimToken == "" {
		return fmt.Errorf("%w: the intent is no longer paused", db.ErrIntentStateConflict)
	}
	node.State, node.Owner = "running", "chat"
	// Record the human turn as a visible activity BEFORE the run starts, so it is
	// ordered ahead of any worker step and never appears without the run happening.
	// Keep the UI copy concise; ExecuteWithMessage writes the server-resolved
	// reference snapshot into the intent transcript as the LLM input.
	uid := intentID
	e.emitActivity(t, db.Activity{NodeID: &uid, Worker: "user", Kind: "user", Summary: message, Detail: message})
	release = false // ownership of the admission passes to the goroutine
	go func() {
		defer e.decInflight(t.ID)
		e.runIntent(ctx, t, "chat", worker, node, requestID, agentMessage, claimToken)
	}()
	return nil
}

func taskExecutionPaused(cause error) bool {
	var abort *agent.AbortCause
	if !errors.As(cause, &abort) {
		return false
	}
	switch abort.Code {
	case "paused_by_user", "paused_by_orchestrator", "paused_on_reload", "paused_race_guard",
		"queued_for_admission", "llm_unavailable_queued", "task_deleted":
		return true
	default:
		return false
	}
}

func sleepCtx(ctx context.Context, d time.Duration) (done bool) {
	select {
	case <-ctx.Done():
		return true
	case <-time.After(d):
		return false
	}
}

// Intent claim leases. A worker heartbeats while it runs; a process that dies stops
// heartbeating, and its claim is returned to the frontier once the lease expires. The
// lease is deliberately several heartbeats long so a slow LLM call cannot lose its claim,
// and the reaper runs on the worker's idle tick rather than on a separate timer.
const (
	intentHeartbeatInterval = 20 * time.Second
	intentClaimLease        = 3 * intentHeartbeatInterval
)

// intentReapInterval is a var so tests can shorten the independent reaper's tick.
var intentReapInterval = 30 * time.Second

// startIntentHeartbeat keeps this intent's lease alive for as long as the run lasts and
// returns a stop function. The first failure to renew means the claim is no longer ours
// (reclaimed by the reaper, or the task was deleted), which is operational signal: log it
// and keep heartbeating so a later run cannot also be stolen silently.
func (e *Engine) startIntentHeartbeat(taskID string, t *Task, intentID int64, token string) func() {
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(intentHeartbeatInterval)
		defer ticker.Stop()
		lost := false
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				if err := t.Store.HeartbeatIntentClaim(intentID, token); err != nil {
					if errors.Is(err, db.ErrIntentClaimLost) {
						if !lost {
							lost = true
							log.Printf("[worker] task %s intent #%d claim was reclaimed while running", taskID, intentID)
						}
						continue
					}
					log.Printf("[worker] task %s intent #%d heartbeat failed: %v", taskID, intentID, err)
				}
			}
		}
	}()
	return func() {
		close(stop)
		<-done
	}
}

// reapDue reports whether this task's reaper may run now, and records that it did.
func (e *Engine) reapDue(taskID string) bool {
	now := time.Now()
	if v, ok := e.reapLast.Load(taskID); ok {
		if last, ok := v.(time.Time); ok && now.Sub(last) < intentReapInterval {
			return false
		}
	}
	e.reapLast.Store(taskID, now)
	return true
}

// reaperLoop returns expired intent claims to the frontier independently of worker
// activity. The lease is several heartbeats long, so this only fires when a run has
// genuinely stopped heartbeating.
func (e *Engine) reaperLoop(ctx context.Context, t *Task) {
	ticker := time.NewTicker(intentReapInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if e.IsPaused(t.ID) || e.IsDeleting(t.ID) {
				continue
			}
			e.reclaimStaleIntents(t)
		}
	}
}

// reclaimStaleIntents returns expired claims to the frontier and wakes the planner when it
// does. This is the crash-recovery half of the lease: without it a phantom 'running' row
// keeps the frontier empty and the task stalls until a human intervenes.
func (e *Engine) reclaimStaleIntents(t *Task) {
	ids, err := t.Store.ReclaimStaleIntents(intentClaimLease)
	if err != nil {
		log.Printf("[worker] task %s reclaiming stale intents: %v", t.ID, err)
		return
	}
	if len(ids) == 0 {
		return
	}
	log.Printf("[worker] task %s reclaimed %d stale intent claim(s): %v", t.ID, len(ids), ids)
	e.touch(t.ID)
	t.Notify()
}

// shouldRecordHuntOutcome gates rememberIntentOutcome (SV-10): the terminal
// CAS must have been won by this worker, the outcome must be a dead end, and
// the run must not have produced a finding (findings record their own win).
func shouldRecordHuntOutcome(settled bool, state string, wrote agent.WriteCounts) bool {
	return settled && (state == "exhausted" || state == "blocked") && wrote.Findings == 0
}

// rememberIntentOutcome records what this direction taught us about its hosts, so a later
// task does not re-walk it. Only failed directions are recorded here: a successful one is
// recorded from the finding itself (db.AddFinding), which carries the real class and name.
// A run that wrote findings did not fail, and a user-stopped run is not evidence either way.
func (e *Engine) rememberIntentOutcome(t *Task, intent *db.Node, state string, wrote agent.WriteCounts) {
	if state != "exhausted" && state != "blocked" {
		return
	}
	if wrote.Findings > 0 {
		return // it produced something: the finding path records it as a win
	}
	pg := e.m.PG()
	if pg == nil {
		return
	}
	ctx := context.Background()
	var payload struct {
		Summary   string  `json:"summary"`
		VulnClass string  `json:"vuln_class"`
		AssetIDs  []int64 `json:"asset_ids"`
	}
	if len(intent.Payload) > 0 {
		// XC-12: asset_ids/summary here decide the hunt-memory hosts; a
		// corrupt payload must not silently record nothing.
		if err := json.Unmarshal(intent.Payload, &payload); err != nil {
			log.Printf("[engine] intent %d: decode outcome payload: %v", intent.ID, err)
		}
	}
	// The planner stores the target assets on the intent payload; that is the scope this
	// direction was actually about.
	hosts, err := pg.HuntHostsForAssets(ctx, payload.AssetIDs)
	if err != nil || len(hosts) == 0 {
		return
	}
	technique := payload.Summary
	if technique == "" {
		technique = "intent #" + strconv.FormatInt(intent.ID, 10)
	}
	for _, host := range hosts {
		_ = pg.RecordHuntMemory(ctx, db.HuntMemoryEntry{
			ScopeHost: host, VulnClass: payload.VulnClass, Technique: technique,
			Outcome: db.HuntFailed, Note: payload.Summary, TaskID: mustParseTaskID(t.ID),
		})
	}
}

// mustParseTaskID converts the task's string id; the graph tables use the numeric id.
func mustParseTaskID(id string) int64 {
	n, _ := strconv.ParseInt(id, 10, 64)
	return n
}

func (e *Engine) claimNext(t *Task, name string) (*db.Node, string) {
	// SV-17: a frontier/claim DB error must not look exactly like "nothing
	// claimable" (the worker loop would poll a broken DB forever, silently).
	// The caller already backs off 800ms on nil; logging makes the outage
	// visible at the claim site.
	fr, err := t.Store.Frontier(20)
	if err != nil {
		log.Printf("[worker %s] task %s frontier read failed: %v", name, t.ID, err)
		return nil, ""
	}
	for _, in := range fr {
		token, cerr := t.Store.ClaimIntentToken(in.ID, name)
		if cerr != nil {
			log.Printf("[worker %s] task %s claim intent #%d failed: %v", name, t.ID, in.ID, cerr)
			continue
		}
		if token != "" {
			return in, token
		}
	}
	return nil, ""
}

// writeGateFailed reports whether a worker run has to be recorded as having covered
// nothing. It is true only in the narrow case the acceptance gate exists for: the run
// finished on its own, the gate was armed, probes happened, nothing was persisted, and the
// nudge budget is spent. Any other terminal reason keeps its own meaning, and a run that
// was cancelled or timed out is not judged here because it never had the chance to write.
func writeGateFailed(reason harness.TerminalReason, wrote agent.WriteCounts, gate *writeGate) bool {
	if gate == nil || gate.probed == nil || gate.wrote == nil || gate.nudges == nil || gate.limit <= 0 {
		return false
	}
	if reason != harness.ReasonCompleted || wrote.Total() > 0 || gate.wrote.Load() {
		return false
	}
	return gate.probed.Load() && gate.nudges.Load() >= int64(gate.limit)
}
