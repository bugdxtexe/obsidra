package server

import (
	"context"
	"fmt"
	"log"
	"log/slog"
	"sort"
	"strconv"
	"strings"
	"sync"

	"obsidra/agent"
	"obsidra/db"
	"obsidra/goalspec"
)

type goalSpec struct {
	Text      string
	VulnClass string
}

// launchTask runs the shared post-creation sequence for a task created via ANY
// path (HTTP createTask or orchestration spawn_task), avoiding copy-paste in two places:
//  1. seed the root asset, feeding the event-driven loop;
//  2. an optional seed intent, so the worker starts without waiting for the first planner round;
//  3. decompose goals asynchronously in the background (emit a "round 0 goal decomposition" round + LLM decomposition steps + one goal each, visible on the page),
//     then engine.Run -- the engine starts only once the goal nodes are ready, avoiding the race where the planner runs before the goals exist.
//
// Asynchronous (goroutine), so the caller returns immediately and both paths behave the same: a task in a second, goals decomposed in the background.
func (s *Server) launchTask(t *Task, seedText string, seedFirstIntent bool) {
	if !s.engine.beginTaskOperation(t.ID) {
		return
	}
	s.seedPolicyConstraints(t)
	s.seed(t, seedText)
	if seedFirstIntent {
		s.seedFirstIntent(t)
	}
	s.engine.decInflight(t.ID)
	if _, err := s.admitTask(t, "bootstrap"); err != nil {
		log.Printf("[concurrency] task %s failed to start: %v", t.ID, err)
	}
	// A description that names an Android package or an APK/IPA is enough: wake the
	// mobile lane without making the operator instruct the planner (idempotent per task).
	go s.maybeAutoDispatchMobile(t)
	// Wide-scope / wildcard / company tasks automatically wake the dedicated recon_hunter
	// agent in parallel so exploit workers stay focused on hunting vulnerabilities.
	go s.maybeAutoDispatchRecon(t)
}

// seedRestoredGoals materializes goals for a task that came back from a restart without any,
// and reports whether it seeded them.
//
// Goal seeding happens at admission (round 0), so a task admitted just before a restart can be
// restored with no goals at all; resuming it directly meant it ran forever without anything to
// judge. createGoals is idempotent, so re-running the pass is safe.
//
// It deliberately SEEDS but never starts the engine: the restore loop keeps paused tasks idle,
// and a paused task must not be made to run - or to spend an LLM call decomposing goals - just
// because the process restarted. The caller starts the engine when the task may run (and the
// resume path seeds this way as well, for a task that was paused before its round 0 finished).
func (s *Server) seedRestoredGoals(t *Task) bool {
	if t == nil || t.Store == nil {
		return false
	}
	goals, err := t.Store.ListByKind(db.KindGoal, 1)
	if err != nil || len(goals) > 0 {
		return false
	}
	if strings.TrimSpace(t.goalText()+t.Description) == "" {
		return false
	}
	ctx := s.engine.execContextFor(s.ctx, t.ID)
	if ctx.Err() != nil || s.engine.IsDeleting(t.ID) {
		return false
	}
	s.seedGoals(ctx, t)
	return true
}

// restoredTaskNeedsGoals reports whether a restored task has nothing to judge against yet.
// Cheap and read-only: the restore loop uses it to decide whether the seeding has to happen
// off the startup path, while seedRestoredGoals re-checks before writing.
func (s *Server) restoredTaskNeedsGoals(t *Task) bool {
	if t == nil || t.Store == nil {
		return false
	}
	if strings.TrimSpace(t.goalText()+t.Description) == "" {
		return false
	}
	goals, err := t.Store.ListByKind(db.KindGoal, 1)
	return err == nil && len(goals) == 0
}

// seedGoals runs the round-0 goal decomposition and emits its result, without starting the
// engine loop. Split out of startTaskEngine so the restore path can seed while still deciding
// separately whether the task may run.
func (s *Server) seedGoals(ctx context.Context, t *Task) {
	s.engine.emitActivity(t, db.Activity{Worker: "planner", Kind: "round",
		Summary: "Round 0 goal decomposition"})
	goals := s.createGoals(ctx, t, func(r db.Activity) {
		s.engine.emitActivity(t, r)
	})
	for _, g := range goals {
		summary := g.Text
		if g.VulnClass != "" {
			summary = fmt.Sprintf("[%s] %s", g.VulnClass, g.Text)
		}
		s.engine.emitActivity(t, db.Activity{Worker: "planner", Kind: "text", Summary: summary})
	}
}

func (s *Server) startTaskEngine(t *Task) {
	ctx := s.engine.execContextFor(s.ctx, t.ID)
	if ctx.Err() != nil || s.engine.IsDeleting(t.ID) {
		return
	}
	s.seedGoals(ctx, t)
	if ctx.Err() != nil || s.engine.IsDeleting(t.ID) {
		return
	}
	s.engine.Run(s.ctx, t)
}

func (s *Server) occupiesConcurrencySlot(t *Task) bool {
	if t == nil {
		return false
	}
	lifecycle := t.lifecycleSnapshot()
	if lifecycle.Queued || lifecycle.Paused || isTerminalStatus(lifecycle.Status) {
		return false
	}
	// Deletion temporarily pauses the Engine but has not committed yet. Preserve
	// the task's slot until PostgreSQL deletion succeeds; otherwise FIFO promotion
	// during the drain window could over-admit if deletion later aborts and the
	// persisted running task is restored.
	if s.engine.IsDeleting(t.ID) {
		return true
	}
	return !s.engine.IsPaused(t.ID) && (s.engine.ReadyFor(t) || s.engine.ActiveLLMCalls(t.ID) > 0)
}

func (s *Server) runningTaskCount(excludeID string) int {
	count := 0
	for _, task := range s.m.List() {
		if task.ID != excludeID && s.occupiesConcurrencySlot(task) {
			count++
		}
	}
	return count
}

// admitTask is the single admission path for new, resumed, rerun and follow-up
// work. It atomically either starts the task or appends it to the persistent FIFO
// queue. mode is bootstrap for a freshly-created task and resume otherwise.
func (s *Server) admitTask(t *Task, mode string) (queued bool, err error) {
	return s.admitTaskWhen(t, mode, false)
}

// admitPausedTask is the task-control resume path. The paused precondition is
// checked under the same scheduler lock as admission so a concurrent pause,
// dequeue or FIFO promotion cannot leave database and Engine state divergent.
func (s *Server) admitPausedTask(t *Task) (queued bool, err error) {
	return s.admitTaskWhen(t, "resume", true)
}

func (s *Server) admitTaskWhen(t *Task, mode string, requirePaused bool) (queued bool, err error) {
	if t == nil {
		return false, fmt.Errorf("task not found")
	}
	if mode != "bootstrap" {
		mode = "resume"
	}
	s.concMu.Lock()
	defer s.concMu.Unlock()
	// Delete installs its barrier under concMu as well. Re-resolve after acquiring
	// the lock so a request that captured a task pointer before successful deletion
	// cannot revive that stale handle after StopTask clears its Engine maps.
	current, exists := s.m.Task(t.ID)
	if !exists || current != t || s.engine.IsDeleting(t.ID) {
		return false, fmt.Errorf("task is being deleted")
	}
	if !s.engine.beginTaskOperation(t.ID) {
		return false, fmt.Errorf("task is being deleted")
	}
	defer s.engine.decInflight(t.ID)
	lifecycle := t.lifecycleSnapshot()
	if requirePaused {
		if isTerminalStatus(lifecycle.Status) {
			return false, fmt.Errorf("a terminal task cannot be continued")
		}
		if !lifecycle.Paused {
			return false, fmt.Errorf("only a paused task can be continued")
		}
		mode = s.resumeAdmissionMode(t)
	}
	leaseIDs, unlockBrowserLeases, leaseErr := s.lockBrowserLeasesForTask(int64Of(t.ID))
	if leaseErr != nil {
		return false, fmt.Errorf("browser lease state unavailable: %w", leaseErr)
	}
	defer unlockBrowserLeases()
	wasTerminal := isTerminalStatus(lifecycle.Status)
	wasPaused := lifecycle.Paused || s.engine.IsPaused(t.ID)
	wasQueued := lifecycle.Queued
	engineWasPaused := s.engine.IsPaused(t.ID)
	enabled, limit := s.m.ConcurrencyLimit()
	ready := s.engine.ReadyFor(t)

	// Work added to a task that is already admitted only needs a wake-up. This
	// matters when the configured limit was lowered below the current running
	// count: an existing task must not suddenly mark itself queued while its
	// planner/workers are still live. Still compare-and-commit the persisted
	// status: a concurrent terminal transition must win instead of being silently
	// reported as a successful follow-up admission.
	if !wasTerminal && !wasPaused && !wasQueued && s.engine.Started(t.ID) && (!enabled || ready) {
		if err := s.m.ApplyTaskAdmission(t.ID, lifecycle.Status, lifecycle.Status, false, "resume", false); err != nil {
			return false, err
		}
		s.engine.syncTaskDeadline(t)
		s.touchBrowserLeaseActivity(leaseIDs)
		s.startAdmittedTask(t, "resume")
		return false, nil
	}

	// Preserve the original first-run mode across repeated admissions. Legacy
	// queued rows have an empty queue_mode, so infer bootstrap from their graph.
	if wasQueued {
		switch lifecycle.QueueMode {
		case "bootstrap":
			mode = "bootstrap"
		case "":
			mode = s.resumeAdmissionMode(t)
		}
	}

	readyBacklog := enabled && s.hasReadyQueuedTask(t.ID)
	atCapacity := enabled && s.runningTaskCount(t.ID) >= limit
	shouldQueue := enabled && (!ready || readyBacklog || atCapacity)

	// Install the execution barrier before reviving a terminal/paused task. Without
	// this ordering, its already-running worker loops can claim the newly-opened
	// intent in the gap between status=running and queued=true.
	if shouldQueue || wasTerminal || wasPaused || wasQueued {
		s.engine.Pause(t.ID, agent.Causef("queued_for_admission", "task is waiting for run admission",
			"the task is waiting for the concurrency queue or an admission state commit, so this execution stopped; it claims intents again only after it gets a run slot"))
	}

	status := lifecycle.Status
	if wasTerminal {
		status = "running"
	}
	if err := s.m.ApplyTaskAdmission(t.ID, lifecycle.Status, status, shouldQueue, mode, wasQueued); err != nil {
		if !engineWasPaused && !wasPaused && !wasQueued {
			s.engine.Resume(t)
		}
		return false, err
	}
	s.engine.syncTaskDeadline(t)
	s.touchBrowserLeaseActivity(leaseIDs)
	if isTerminalStatus(lifecycle.Status) && status == "running" {
		// ApplyTaskAdmission reset this revived run's persisted clock (done and failed as
		// well as timeout). Clear the matching Engine gates before either parking it in
		// FIFO or starting work; otherwise the old settling/deadline flags would make
		// every worker skip forever or run with the previous budget.
		s.engine.resetTimeoutRevival(t.ID)
	}
	if shouldQueue {
		if !wasQueued {
			summary := fmt.Sprintf("Queued: the concurrency limit of %d is reached; it starts automatically once a slot frees up", limit)
			switch {
			case !ready:
				summary = "Queued: no runnable LLM profile right now; it starts automatically once the config recovers"
			case readyBacklog:
				summary = "Queued: an earlier task is already waiting to run, so it will start automatically in FIFO order"
			}
			s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: summary})
		}
		return true, nil
	}
	s.startAdmittedTask(t, mode)
	return false, nil
}

func (s *Server) hasReadyQueuedTask(excludeID string) bool {
	for _, task := range s.m.List() {
		lifecycle := task.lifecycleSnapshot()
		if task.ID != excludeID && lifecycle.Queued && !lifecycle.Paused && !isTerminalStatus(lifecycle.Status) && s.engine.ReadyFor(task) {
			return true
		}
	}
	return false
}

func (s *Server) startAdmittedTask(t *Task, mode string) {
	if mode == "bootstrap" {
		if !s.engine.beginTaskOperation(t.ID) {
			return
		}
		// A first-run task may have kept the Engine pause barrier while waiting
		// in the concurrency queue. Clear it only after operation admission, or
		// startTaskEngine's first execContextFor call would return a cancelled
		// context and silently strand the dequeued task.
		if s.engine.IsPaused(t.ID) {
			s.engine.Resume(t)
		}
		go func() {
			defer s.engine.decInflight(t.ID)
			s.startTaskEngine(t)
		}()
		return
	}
	// A task can be paused before its round 0 finished, or restored after a restart in that
	// window: materialise the goals now, before it resumes. No-op once they exist.
	// SV-12: seeding can call the LLM decomposer, and this path runs under
	// concMu (admitTaskWhen/reconcileConcurrency) — holding it across the
	// model call froze pause/delete/admission for every task. Mirror the
	// bootstrap branch above: register the operation under the lock, then
	// seed + run in a goroutine after it.
	if s.restoredTaskNeedsGoals(t) {
		if s.engine.beginTaskOperation(t.ID) {
			// Clear the queue pause barrier synchronously (cheap, under the
			// lock): seedRestoredGoals seeds via execContextFor, which returns
			// a cancelled context while paused — seeding before Resume would
			// silently no-op, and deferring Resume into the goroutine leaves
			// the just-promoted task paused past reconcileConcurrency's return.
			s.engine.Resume(t)
			// Coordinator registration is cheap and part of admission (the
			// pre-SV-12 sync path started them before returning); only the
			// potentially minutes-long LLM seeding belongs in the goroutine.
			s.engine.startDeadlineCoordinator(s.ctx, t)
			s.engine.startNoResultCoordinator(s.ctx, t)
			go func() {
				defer s.engine.decInflight(t.ID)
				s.seedRestoredGoals(t)
				if s.engine.IsDeleting(t.ID) {
					return
				}
				s.engine.Run(s.ctx, t)
			}()
		}
		return
	}
	s.engine.Run(s.ctx, t)
	s.engine.Resume(t)
	// Run returns early for an already-started task. Explicitly ensure a timeout
	// coordinator exists after resume; resetTimeoutRevival cleared the completed
	// coordinator's marker and the next real call will stamp a fresh deadline.
	s.engine.startDeadlineCoordinator(s.ctx, t)
	s.engine.startNoResultCoordinator(s.ctx, t)
}

func (s *Server) reconcileConcurrency() {
	s.concMu.Lock()
	defer s.concMu.Unlock()
	enabled, limit := s.m.ConcurrencyLimit()

	// A task whose provider chain becomes unavailable cannot do useful work and
	// must not reserve a limited running slot forever. Park it persistently so a
	// later profile edit/recovery can re-enter through the same FIFO path.
	if enabled {
		for _, task := range s.m.List() {
			lifecycle := task.lifecycleSnapshot()
			if lifecycle.Queued || lifecycle.Paused || s.engine.IsPaused(task.ID) || s.engine.IsDeleting(task.ID) ||
				isTerminalStatus(lifecycle.Status) || s.engine.ReadyFor(task) || s.engine.ActiveLLMCalls(task.ID) > 0 {
				continue
			}
			mode := s.resumeAdmissionMode(task)
			s.engine.Pause(task.ID, agent.Causef("llm_unavailable_queued", "LLM unavailable, task moved to the waiting queue",
				"the task cannot currently resolve a runnable Planner/Worker LLM, so its concurrency slot was released; it continues in queue order once the config recovers"))
			if err := s.m.EnqueueTask(task.ID, mode); err != nil {
				s.engine.Resume(task)
				log.Printf("[concurrency] task %s failed to enqueue because the LLM is unavailable: %v", task.ID, err)
				continue
			}
			s.engine.emitActivity(task, db.Activity{Worker: "system", Kind: "text",
				Summary: "Queued: no runnable LLM profile right now; it starts automatically once the config recovers"})
		}
	}

	type queuedTask struct {
		task      *Task
		lifecycle taskLifecycleState
	}
	queued := []queuedTask{}
	for _, task := range s.m.List() {
		lifecycle := task.lifecycleSnapshot()
		if lifecycle.Queued && !isTerminalStatus(lifecycle.Status) {
			queued = append(queued, queuedTask{task: task, lifecycle: lifecycle})
		}
	}
	sort.SliceStable(queued, func(i, j int) bool {
		left, right := queued[i].lifecycle.QueuedAt, queued[j].lifecycle.QueuedAt
		if left == 0 {
			left = queued[i].task.CreatedAt * int64(1e9)
		}
		if right == 0 {
			right = queued[j].task.CreatedAt * int64(1e9)
		}
		if left != right {
			return left < right
		}
		// Old rows may not have queued_at and task creation timestamps are only
		// kept to second precision in memory. Task ids are monotonic, providing a
		// deterministic oldest-first fallback for those ties.
		leftID, leftErr := strconv.ParseInt(queued[i].task.ID, 10, 64)
		rightID, rightErr := strconv.ParseInt(queued[j].task.ID, 10, 64)
		if leftErr == nil && rightErr == nil {
			return leftID < rightID
		}
		return queued[i].task.ID < queued[j].task.ID
	})
	slots := len(queued)
	if enabled {
		slots = limit - s.runningTaskCount("")
	}
	for _, entry := range queued {
		if slots <= 0 {
			break
		}
		task := entry.task
		lifecycle := task.lifecycleSnapshot()
		// Keep FIFO order, but do not consume a concurrency slot for a task
		// whose explicit chain/global provider is unavailable. It will be retried
		// after the user configures or resets its LLM chain.
		if lifecycle.Paused || (enabled && !s.engine.ReadyFor(task)) {
			continue
		}
		mode := lifecycle.QueueMode
		if mode != "bootstrap" && mode != "resume" {
			mode = s.resumeAdmissionMode(task)
		}
		if mode != "bootstrap" {
			mode = "resume"
		}
		if !s.engine.beginTaskOperation(task.ID) {
			continue
		}
		if err := s.m.ApplyTaskAdmission(task.ID, lifecycle.Status, lifecycle.Status, false, mode, false); err != nil {
			s.engine.decInflight(task.ID)
			continue
		}
		s.engine.syncTaskDeadline(task)
		s.startAdmittedTask(task, mode)
		s.engine.decInflight(task.ID)
		slots--
	}
}

// reviveTask makes a stopped task run again: it pulls a terminal state (done/failed/timeout) back to running,
// clears the pause, and (re)starts the engine loop + wakes it. For a task already running and not paused, only one
// Notify inside Run remains, which is nearly side-effect free. Used by "the main agent set_goals adds a goal" and "rerun a blocked intent".
//
// Why an explicit revive is required: the terminal gate of the planner/worker loops (engine.go) swallows ordinary notifies -- changing
// the graph + Notify alone cannot wake an already-finished task; and after a restart a terminal task's goroutine may be gone, so Run is needed too.
func (s *Server) reviveTask(t *Task) {
	if t == nil {
		return
	}
	if _, err := s.admitTask(t, "resume"); err != nil {
		log.Printf("[revive] task %s failed to resume: %v", t.ID, err)
	}
}

// createGoals materializes the goal node(s) under the task root. A targets-only
// description gets the fixed default goal with no model call; a description-only task
// asks the LLM to derive goals from it (and stays goal-less with a visible warning if
// that fails); a supplied goal keeps the original LLM path, with the raw goal as the
// single-goal fallback when the LLM yields nothing.
// Returns the seeded specs so callers can emit activity records for them.
// emit, when non-nil, is forwarded to DecomposeGoals so LLM steps are visible in the UI.
// structuredFallbackGoal builds a goal payload from raw text when no LLM decomposition
// is possible. The operator's text is preserved verbatim (callers rely on it), while the
// executable fields make the goal provable and budgeted. With no description at all this
// is the only way a goal gets structure.
func structuredFallbackGoal(text, source string) map[string]any {
	text = strings.TrimSpace(text)
	// Stamp the explicit proof mode so the gate never has to guess from wording:
	// exhaustive operator text is open_ended (requires exhaustion); finite/concrete
	// goals stay finite, even when the text happens to contain "as many ... as
	// possible". No default intent cap is stamped: a fixed quota strands multi-step
	// goals before their success criteria are proven.
	mode := agent.InferGoalMode(text, "")
	payload := map[string]any{
		"text":             text,
		"success_criteria": "The goal statement is demonstrably satisfied with reproducible evidence and recorded impact.",
		"proof_required":   "reproducible PoC/request-response evidence with demonstrated impact",
		"goal_mode":        mode,
		"source":           source,
	}
	if drafts := goalspec.Derive(text); len(drafts) > 0 {
		targets := make([]string, 0, len(drafts))
		for _, d := range drafts {
			targets = append(targets, d.Target...)
		}
		payload["target"] = targets
		payload["success_criteria"] = drafts[0].SuccessCriteria
		payload["proof_required"] = drafts[0].ProofRequired
	}
	if mode == agent.GoalModeOpenEnded {
		// An open-ended hunt has no finite intent quota: it stays open until
		// the hunt is exhausted after its frontier drains. Task-level budgets and
		// timeouts still bound cost.
		payload["success_criteria"] = agent.DefaultHuntSuccessCriteria
	}
	return payload
}

// descriptionDerivedGoalPayload builds the goal payload for one goal derived
// deterministically from a task description. goal_mode is explicit so the
// proof gate never re-infers it from the sanitized draft text alone (the draft
// says "at least one vulnerability" even when the operator asked for an
// exhaustive hunt). An open_ended derived goal carries the exhaustion criterion.
// Derived goals get no intent cap; only an explicit operator/model request does.
func descriptionDerivedGoalPayload(d goalspec.Draft, goalMode string) map[string]any {
	payload := map[string]any{
		"text": d.Text, "target": d.Target, "success_criteria": d.SuccessCriteria,
		"proof_required": d.ProofRequired, "goal_mode": goalMode, "source": "description",
	}
	if goalMode == agent.GoalModeOpenEnded {
		payload["success_criteria"] = agent.DefaultHuntSuccessCriteria
	}
	return payload
}

// logGoalDecompositionFallback is the loud failure signal for goal
// decomposition (P1-18): the LLM decomposer produced nothing usable, so
// createGoals fell back to a structured/default goal. The fallback still
// seeds a provable goal — availability is preserved — but the failure is
// logged at error level with structured fields (tag=goals) instead of
// being silently swallowed. The deterministic targets-only "default" goal
// path does not call this: no LLM was involved, so there is nothing to
// complain about.
func logGoalDecompositionFallback(taskID, planMode, fallback string) {
	slog.Error("goal decomposition produced no usable goal; using fallback goal",
		slog.String("tag", "goals"),
		slog.String("event", "goal_decomposition_fallback"),
		slog.String("task_id", taskID),
		slog.String("plan_mode", planMode),
		slog.String("fallback", fallback),
	)
}

func (s *Server) createGoals(ctx context.Context, t *Task, emit func(db.Activity)) []goalSpec {
	if t == nil {
		return nil
	}
	// One seeding writer per exploration: creation-time seeding and admission
	// both call this; the DB claim below is the cross-process guarantee, so
	// the in-process lock only needs to be per-exploration — a global lock
	// held across an LLM decomposition starved all other tasks' seeding.
	seedMu, _ := s.goalSeedMus.LoadOrStore(t.ExpID, &sync.Mutex{})
	seedMu.(*sync.Mutex).Lock()
	defer seedMu.(*sync.Mutex).Unlock()
	// Idempotent: a restart or a retried admission must not duplicate goal nodes.
	if existing, err := t.Store.ListByKind("goal", 1); err == nil && len(existing) > 0 {
		return nil
	}
	// Cross-process single writer: the DB claim makes duplication impossible even when
	// several instances race the same exploration.
	claimedSeed := false
	if s.m != nil && s.m.pg != nil {
		claimed, err := s.m.pg.ClaimGoalSeeding(t.ExpID)
		if err != nil {
			log.Printf("[goals] task %s goal-seed claim failed (exp %d): %v", t.ID, t.ExpID, err)
			return nil
		}
		if !claimed {
			log.Printf("[goals] task %s goal seeding already claimed (exp %d); skipping", t.ID, t.ExpID)
			return nil
		}
		claimedSeed = true
	}
	if claimedSeed {
		// The claim row is permanent (db.ClaimGoalSeeding never releases), so
		// a pass that exits without writing any goal node would burn the
		// claim forever and no later admission could ever seed this task
		// (A: "goal nodes = 0"). Release it when this pass wrote nothing;
		// goals written by the LLM decomposer itself also count as written.
		defer func() {
			if existing, err := t.Store.ListByKind(db.KindGoal, 1); err == nil && len(existing) == 0 {
				if _, err := s.m.pg.Exec(`DELETE FROM goal_seeding WHERE exploration_id=$1`, t.ExpID); err != nil {
					log.Printf("[goals] task %s releasing unused goal-seed claim (exp %d): %v", t.ID, t.ExpID, err)
				} else {
					log.Printf("[goals] task %s wrote no goal nodes; released goal-seed claim for a later retry", t.ID)
				}
			}
		}()
	}
	// SV-5: snapshot the goal once; regeneration may replace it concurrently.
	goalText := t.goalText()
	// Use the SAME LLM the task runs on (its pinned profile, else the active profile),
	// NOT agent.FromEnv() — the LLM is configured via the UI (DB profile), not env vars,
	// so FromEnv returned empty and every task silently fell back to the crude rule
	// splitter (which shredded URLs / made meaningless 2-way splits).
	plan := agent.PlanGoal(goalText, t.Description)
	if plan.Mode == agent.GoalModeProvided && strings.TrimSpace(goalText) == agent.DefaultHuntGoal {
		// The goal was resolved at creation from a targets-only description; it is the
		// default, not an operator instruction, so it must not be decomposed by the LLM.
		plan = agent.GoalPlan{Mode: agent.GoalModeDefault, Text: agent.DefaultHuntGoal}
	}
	if plan.Mode == agent.GoalModeNone {
		return nil
	}
	// Persist the resolved goal back onto the task row when the operator supplied none, so
	// tasks.goal and the UI reflect the generated goal instead of staying empty.
	persistResolved := func(specs []goalSpec) []goalSpec {
		if strings.TrimSpace(t.goalText()) != "" || len(specs) == 0 || s.m == nil || s.m.pg == nil {
			return specs
		}
		if id, err := strconv.ParseInt(t.ID, 10, 64); err == nil {
			if err := s.m.pg.SetTaskGoal(id, specs[0].Text); err != nil {
				log.Printf("[goals] task %s persisting resolved goal: %v", t.ID, err)
			} else {
				t.setGoalText(specs[0].Text)
			}
		}
		return specs
	}
	if plan.Mode == agent.GoalModeDefault {
		// A targets-only description gets the fixed default goal; no model call, so the
		// choice is deterministic and costs nothing.
		origin, _ := t.Store.OriginFactID()
		payload := structuredFallbackGoal(plan.Text, "default")
		if targets := goalspec.Derive(t.Description); len(targets) > 0 {
			payload["target"] = targets[0].Target
		}
		id, _ := t.Store.AddNode(db.KindGoal, payload, 0, "open", "system", nil)
		if origin > 0 && id > 0 {
			_ = t.Store.Link(origin, db.RelSpawns, id)
		}
		return persistResolved([]goalSpec{{Text: plan.Text}})
	}

	var specs []goalSpec
	var as *db.AssetStore
	if s.m != nil {
		as = s.m.Assets()
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	s.engine.BeginLLMCall(t.ID)
	goalRuntime := s.agentsForTask(t).runtime
	decomposed := agent.DecomposeGoalsWithProvider(ctx, goalRuntime, s.m.dir, goalText, t.Description, as, t.Store, taskID,
		plan.Mode == agent.GoalModeDescription, goalRuntime.nonStreaming(), goalRuntime.maxTokens(), emit)
	s.engine.EndLLMCall(t.ID)
	for _, g := range decomposed {
		if strings.TrimSpace(g.Text) != "" {
			specs = append(specs, goalSpec{Text: g.Text, VulnClass: g.VulnClass})
		}
	}
	if len(specs) == 0 {
		// Deterministic fallback for description-only tasks: derive executable specs from
		// the description itself (targets, proof bar, required test plan) instead of one
		// generic hunt goal. An explicitly PROVIDED operator goal is never replaced: the
		// decomposer's failure falls back to that raw goal below.
		if plan.Mode == agent.GoalModeDescription {
			// Derive candidate targets from the description, then collapse sibling hosts
			// into product-area goals (check-bunny shape), not one goal per host.
			var candidates []string
			for _, d := range goalspec.Derive(t.Description + "\n" + goalText) {
				candidates = append(candidates, d.Target...)
			}
			drafts := goalspec.DeriveAreaGoals(candidates, t.Description)
			if len(drafts) > 0 {
				log.Printf("[goals] task %s: LLM decomposition produced nothing; deriving %d structured goal(s) from the description", t.ID, len(drafts))
				logGoalDecompositionFallback(t.ID, string(plan.Mode), "description_derived")
				if emit != nil {
					emit(db.Activity{Worker: "planner", Kind: "text", Summary: "Goal decomposition unavailable — derived structured goals from the task description."})
				}
				origin, _ := t.Store.OriginFactID()
				derivedMode := agent.InferGoalMode(goalText+"\n"+t.Description, "")
				for _, d := range drafts {
					payload := descriptionDerivedGoalPayload(d, derivedMode)
					id, _ := t.Store.AddNode(db.KindGoal, payload, 0, "open", "system", nil)
					if origin > 0 && id > 0 {
						_ = t.Store.Link(origin, db.RelSpawns, id)
					}
					specs = append(specs, goalSpec{Text: d.Text})
				}
				return persistResolved(specs)
			}
		}
		if plan.Mode == agent.GoalModeDescription {
			// No target could be derived from the description either; a goal-less task
			// cannot be judged or driven, so fall back to the default hunt goal and say so.
			log.Printf("[goals] task %s: goal derivation from the description produced nothing; falling back to the default hunt goal", t.ID)
			logGoalDecompositionFallback(t.ID, string(plan.Mode), "default_hunt_goal")
			if emit != nil {
				emit(db.Activity{Worker: "planner", Kind: "text", Summary: "Goal derivation failed — using the default hunt goal; add a goal to refine it."})
			}
			origin, _ := t.Store.OriginFactID()
			id, _ := t.Store.AddNode(db.KindGoal, structuredFallbackGoal(agent.DefaultHuntGoal, "fallback"), 0, "open", "system", nil)
			if origin > 0 && id > 0 {
				_ = t.Store.Link(origin, db.RelSpawns, id)
			}
			return persistResolved([]goalSpec{{Text: agent.DefaultHuntGoal}})
		}
		// Provided goal, no decomposition (LLM error / no provider, or a goal-only task
		// with no description): keep the operator's text verbatim but give the goal the
		// executable fields so it is provable and budgeted instead of raw prose.
		if g := strings.TrimSpace(goalText); g != "" {
			log.Printf("[goals] task %s: the LLM goal decomposition produced nothing; storing the provided goal with structured fallback fields", t.ID)
			logGoalDecompositionFallback(t.ID, string(plan.Mode), "structured_fallback_goal")
			origin, _ := t.Store.OriginFactID()
			id, _ := t.Store.AddNode(db.KindGoal, structuredFallbackGoal(g, "fallback"), 0, "open", "system", nil)
			if origin > 0 && id > 0 {
				_ = t.Store.Link(origin, db.RelSpawns, id)
			}
			specs = []goalSpec{{Text: g}}
		}
	}
	return persistResolved(specs)
}

// creationSeedContext decides the context for creation-time goal seeding
// (A): admission parks a queued task behind the engine Pause barrier, and
// execContextFor then returns an already-cancelled context — so seeding via
// execContextFor bailed exactly in the queued case seedGoalsAtCreation exists
// for, leaving the task goal-less until promotion. Goal seeding is a DB
// write (plus an optional LLM decompose), not task execution, so it runs on
// the service context and only the delete barrier and service shutdown stop
// it.
func (s *Server) creationSeedContext(t *Task) (context.Context, bool) {
	if t == nil || s.engine == nil || s.ctx == nil {
		return nil, false
	}
	if s.ctx.Err() != nil || s.engine.IsDeleting(t.ID) {
		return nil, false
	}
	return s.ctx, true
}

// seedGoalsAtCreation runs the goal pass as soon as a task exists, instead of waiting for
// admission: a queued task without a concurrency slot used to sit goal-less (and "n/a") until
// a restart reseeded it. createGoals is idempotent, so admission still proceeds normally.
func (s *Server) seedGoalsAtCreation(t *Task) {
	ctx, ok := s.creationSeedContext(t)
	if !ok {
		if t != nil {
			log.Printf("[goals] task %s creation-time goal seeding skipped (deleting or service stopping)", t.ID)
		}
		return
	}
	s.createGoals(ctx, t, func(a db.Activity) { s.engine.emitActivity(t, a) })
}
