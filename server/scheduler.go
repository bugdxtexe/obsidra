package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"

	"obsidra/db"
)

// Scheduler drives P3 triggers: on each tick it fires due interval triggers and
// scans for new findings / newly-met goals (any task) to fire event triggers.
// Each fire enqueues a NEW conversation on the agent's per-agent trigger queue
// (StartTriggeredRun): fires for the same agent run one at a time in FIFO order,
// distinct agents still run concurrently. State is persisted (per-trigger last_fire
// + finding watermark + fired-goal set) after successful enqueue (SV-4), so a
// restart resumes at-least-once: a crash between enqueue and persist can
// re-fire once, but a failed fire is never silently consumed.
// SV-4 pass-3: fires go through the persistent outbox (see scheduler_outbox.go)
// when the db v49 API is present — enqueue-then-fire-then-mark with dedup key
// "<triggerID>:<kind>:<event identity>", replayed at tick start before any
// watermark advances. Without it the pass-2 inline path above applies.
// Triggers only attach to CUSTOM agents.
type Scheduler struct {
	s    *Server
	pg   *db.DB
	tick time.Duration
	// outbox is the SV-4 persistent fire outbox (nil → pass-2 inline fallback).
	outbox schedulerOutboxIface
	// startRunFn is the fire seam (tests); nil → s.StartTriggeredRun.
	startRunFn func(agentKey, title, message string, taskID int64, mergeable bool, taskDesc, taskGoal string) bool
	// replayedKeys holds outbox keys fired by this tick's replay passes so a
	// scan revisiting the same event does not re-enqueue/re-fire it.
	replayedKeys map[string]bool
	// replayFails counts consecutive failed replay fires per outbox key.
	replayFails map[string]int
	// recentFired (SV-4 pass-5) records outbox keys this process successfully
	// fired, for the bounded in-process dedup in replay (see
	// scheduler_outbox.go). Guarded by recentFiredMu; entries older than
	// schedulerRecentFiredTTL are pruned opportunistically on replay.
	recentFiredMu sync.Mutex
	recentFired   map[string]time.Time
	// firedGCDone bounds the fired-row GC sweep to once per tick; step()
	// resets it at tick start.
	firedGCDone bool
	// triageLaneLast throttles each recovery lane (the sweep scans findings and can
	// start expensive agent runs, so it must not run every 5s tick).
	triageLaneLast map[string]time.Time
	// missed-review auto-fire state: sweep throttle + in-flight guard so a
	// slow reviewer run is never started twice for the same task.
	missedMu        sync.Mutex
	missedLastCheck time.Time
	missedInFlight  map[string]bool
	missedSem       chan struct{}
	startedAt       time.Time
}

const (
	schedKeyLastFinding    = "last_finding_id"    // watermark: max finding node id fired for
	schedKeyFiredGoals     = "fired_goals"        // JSON array of goal node ids already fired
	schedKeyLastTimeout    = "last_timeout_id"    // watermark: max task id fired for task timeout
	schedKeyLastToolCall   = "last_toolcall_id"   // watermark: max activity id fired for tool call
	schedKeyLastTaskCreate = "last_taskcreate_id" // watermark: max task id fired for task create
	// triage_recovery_attempts maps finding id → recovery fires already made, so an
	// interrupted triage is retried a bounded number of times and never forever.
	schedKeyTriageRecovery      = "triage_recovery_attempts"
	schedKeyTriageStaleRecovery = "triage_stale_recovery_attempts"
)

func newScheduler(s *Server) *Scheduler {
	sc := &Scheduler{s: s, tick: 5 * time.Second}
	if s != nil && s.m != nil {
		sc.pg = s.m.pg
	}
	sc.outbox = schedulerOutboxFor(sc.pg)
	return sc
}

// Run loops until ctx is done, ticking the scheduler. Started once from server New.
func (sc *Scheduler) Run(ctx context.Context) {
	if sc.pg == nil {
		return
	}
	sc.startedAt = time.Now()
	sc.init()
	t := time.NewTicker(sc.tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			sc.s.reconcileConcurrency() // concurrency cap: start queued tasks as soon as a slot frees up
			sc.step()
		}
	}
}

// init seeds the watermarks on first run so pre-existing findings/goals don't all
// fire at once — only events created AFTER the scheduler first starts count.
func (sc *Scheduler) init() {
	if sc.mustState(schedKeyLastFinding) == "" {
		var maxID int64
		if evs, err := sc.pg.NewFindingsSince(0); err == nil {
			for _, e := range evs {
				if e.NodeID > maxID {
					maxID = e.NodeID
				}
			}
		}
		sc.setStateLogged(schedKeyLastFinding, strconv.FormatInt(maxID, 10))
	}
	if sc.mustState(schedKeyFiredGoals) == "" {
		set := map[int64]bool{}
		if evs, err := sc.pg.MetGoals(); err == nil {
			for _, e := range evs {
				set[e.NodeID] = true
			}
		}
		sc.saveFiredGoalSet(set)
	}
	if sc.mustState(schedKeyLastTimeout) == "" {
		var maxID int64
		if evs, err := sc.pg.TimedOutTasksSince(0); err == nil {
			for _, e := range evs {
				if e.NodeID > maxID {
					maxID = e.NodeID
				}
			}
		}
		sc.setStateLogged(schedKeyLastTimeout, strconv.FormatInt(maxID, 10))
	}
	if sc.mustState(schedKeyLastToolCall) == "" {
		var maxID int64
		if evs, err := sc.pg.NewToolCallsSince(0); err == nil {
			for _, e := range evs {
				if e.NodeID > maxID {
					maxID = e.NodeID
				}
			}
		}
		sc.setStateLogged(schedKeyLastToolCall, strconv.FormatInt(maxID, 10))
	}
	if sc.mustState(schedKeyLastTaskCreate) == "" {
		var maxID int64
		if evs, err := sc.pg.NewTasksSince(0); err == nil {
			for _, e := range evs {
				if e.NodeID > maxID {
					maxID = e.NodeID
				}
			}
		}
		sc.setStateLogged(schedKeyLastTaskCreate, strconv.FormatInt(maxID, 10))
	}
}

func (sc *Scheduler) step() {
	sc.replayedKeys = map[string]bool{}
	sc.firedGCDone = false
	// SV-4: replay pending outbox fires FIRST — crash leftovers must fire before
	// any scan below advances a watermark past their source events.
	sc.replayPendingSchedulerEvents(schedulerReplayLimit)
	// SV-4 pass-4: once-per-tick GC of fired rows older than 24h (rows left
	// by the mark fallback). Runs before the trigger scans so an early
	// return below cannot skip it tick after tick.
	sc.gcFiredSchedulerEvents(time.Now())
	// Recovery runs before the trigger checks: a finding whose triage run died with
	// the backend restart has no trigger row to re-fire it.
	sc.recoverTriage()
	// Missed-opportunities auto-review runs independently of agent triggers
	// (it must fire even when no custom-agent triggers exist).
	sc.missedReviewSweep()
	triggers, err := sc.pg.ListEnabledTriggers()
	if err != nil {
		log.Printf("[scheduler] list enabled triggers: %v", err)
		return
	}
	if len(triggers) > 0 {
		sc.fireIntervals(triggers)
		sc.fireFindings(triggers)
		sc.fireGoals(triggers)
		sc.fireTaskTimeouts(triggers)
		sc.fireToolCalls(triggers)
		sc.fireTaskCreates(triggers)
	}
	// Fire what the scans (and triage recovery) just enqueued, same tick.
	sc.replayPendingSchedulerEvents(schedulerReplayLimit)
}

// triageRecoveryMark is the persisted recovery history for one finding: how many
// retries were fired and when the last one started.
type triageRecoveryMark struct {
	Count    int   `json:"n"`
	LastUnix int64 `json:"last"`
}

// triageRetryGap is the minimum spacing between recovery fires for one finding. A
// triage run can last up to the agent run budget, so a shorter gap would stack a
// second expensive verification on top of a live one.
const triageRetryGap = 20 * time.Minute

// triageRecoveryWindow is one recovery lane. "fresh" retries runs interrupted by a
// restart within hours; "stale" drains the cold backlog older than that, which the
// fresh window structurally never reaches (150 findings older than 3h sat pending
// forever because of it). The stale lane is deliberately slower: one or two runs per
// throttle window, bounded attempts, its own persisted state.
type triageRecoveryWindow struct {
	Name        string
	MinAge      time.Duration
	MaxAge      time.Duration
	Batch       int
	MaxAttempts int
	Throttle    time.Duration
	RetryGap    time.Duration
	StateKey    string
}

func triageRecoveryWindows() []triageRecoveryWindow {
	return []triageRecoveryWindow{
		{Name: "fresh", MinAge: 15 * time.Minute, MaxAge: 3 * time.Hour, Batch: 3, MaxAttempts: 3, Throttle: time.Minute, RetryGap: triageRetryGap, StateKey: schedKeyTriageRecovery},
		{Name: "stale", MinAge: 3 * time.Hour, MaxAge: 30 * 24 * time.Hour, Batch: 2, MaxAttempts: 2, Throttle: 10 * time.Minute, RetryGap: triageRetryGap, StateKey: schedKeyTriageStaleRecovery},
	}
}

// recoverTriage re-fires triage for findings still pending after an interrupted run
// (or left in the cold backlog). A finding trigger is one-shot: if the backend
// restarts before the triager records a verdict, the watermark has moved past the
// report_finding event and nothing re-fires it. Each lane is throttled and bounded
// so a backlog cannot turn into a run storm.
func (sc *Scheduler) recoverTriage() {
	for _, window := range triageRecoveryWindows() {
		sc.recoverTriageWindow(window)
	}
}

func (sc *Scheduler) recoverTriageWindow(window triageRecoveryWindow) {
	now := time.Now()
	if sc.triageLaneLast == nil {
		sc.triageLaneLast = map[string]time.Time{}
	}
	if last := sc.triageLaneLast[window.Name]; !last.IsZero() && now.Sub(last) < window.Throttle {
		return
	}
	sc.triageLaneLast[window.Name] = now
	attempts := map[string]triageRecoveryMark{}
	if raw := sc.mustState(window.StateKey); raw != "" {
		if err := json.Unmarshal([]byte(raw), &attempts); err != nil {
			attempts = map[string]triageRecoveryMark{}
		}
	}
	findings, err := sc.pg.PendingFindingsForTriageRecovery(window.MinAge, window.MaxAge, window.Batch)
	if err != nil {
		log.Printf("[scheduler] triage recovery (%s) pending findings: %v", window.Name, err)
		return
	}
	if len(findings) == 0 {
		return
	}
	changed := false
	for _, f := range findings {
		key := strconv.FormatInt(f.FindingID, 10)
		mark := attempts[key]
		if mark.Count >= window.MaxAttempts {
			continue
		}
		// A triage run can take many minutes; re-firing while the previous recovery run
		// is still alive duplicates the whole expensive verification. Space retries by
		// the run budget so a retry only happens after the prior run must have ended.
		if mark.LastUnix > 0 && now.Unix()-mark.LastUnix < int64(window.RetryGap.Seconds()) {
			continue
		}
		msg := fmt.Sprintf("[Recovery: the original triage run for this finding ended without recording a verdict (it was interrupted, usually by a backend restart). Triage it now.]\n\n"+
			"finding_id=%d finding_node_id=%d task_id=%d\n\n%s", f.FindingID, f.NodeID, f.TaskID, triagerToolCallMessage)
		if window.Name == "stale" {
			msg = fmt.Sprintf("[Cold backlog recovery: this finding has been pending since %s with no triage verdict, older than the interrupted-run window. It needs a verdict now - triage it.]\n\n"+
				"finding_id=%d finding_node_id=%d task_id=%d\n\n%s", f.CreatedAt.UTC().Format(time.RFC3339), f.FindingID, f.NodeID, f.TaskID, triagerToolCallMessage)
		}
		// SV-4: route through the outbox (keyed by lane+finding+attempt, so a
		// crash between enqueue and fire replays instead of losing the retry).
		fire := triggerFire{
			Key: fmt.Sprintf("triage-%s:%d:%d", window.Name, f.FindingID, mark.Count),
			Payload: schedulerFirePayload{
				Kind: "triage_recovery", AgentKey: "triager",
				Title: fmt.Sprintf("triage recovery · task#%d", f.TaskID), Message: msg,
				TaskID: f.TaskID, Mergeable: true, TaskDesc: f.TaskDesc, TaskGoal: f.TaskGoal,
			},
		}
		if !sc.dispatchFires([]triggerFire{fire}) {
			// Not enqueued: do not burn a recovery attempt on a fire that
			// never happened (SV-4); the next window retries it.
			continue
		}
		mark.Count++
		mark.LastUnix = now.Unix()
		attempts[key] = mark
		changed = true
	}
	if changed {
		if b, err := json.Marshal(attempts); err == nil {
			sc.setStateLogged(window.StateKey, string(b))
		} else {
			log.Printf("[scheduler] triage recovery (%s) attempts encode: %v", window.Name, err)
		}
	}
}

// fireIntervals fires triggers whose interval has elapsed since last_fire.
func (sc *Scheduler) fireIntervals(triggers []*db.AgentTrigger) {
	now := time.Now()
	for _, tr := range triggers {
		if tr.IntervalSec <= 0 {
			continue
		}
		due := tr.LastFire == nil || now.Sub(*tr.LastFire) >= time.Duration(tr.IntervalSec)*time.Second
		if !due {
			continue
		}
		ctx := "\n\n[This run was triggered on a schedule]" + now.Format(" 2006-01-02 15:04:05 MST")
		// SV-4: persist last_fire only after the fire was enqueued. Touching
		// first lost the event on start failure; ignoring its error hid
		// scheduler stalls. (Crash between enqueue and touch can still
		// double-fire once on restart: at-least-once beats lost.) With the
		// outbox the touch moves to replay-fire time (scheduler_outbox.go);
		// the inline fallback touches here as in pass 2.
		fire := triggerFire{
			Key: intervalSlotKey(tr.ID, tr.LastFire),
			Payload: schedulerFirePayload{
				TriggerID: tr.ID, Kind: "interval", AgentKey: tr.AgentKey,
				Title:   fmt.Sprintf("Scheduled trigger · %s", now.Format("15:04")),
				Message: tr.IntervalMessage + ctx,
			},
		}
		if sc.dispatchFires([]triggerFire{fire}) {
			if sc.outbox == nil {
				if err := sc.pg.TouchTriggerFire(tr.ID); err != nil {
					log.Printf("[scheduler] touch trigger %d after fire: %v", tr.ID, err)
				}
			}
		} else {
			log.Printf("[scheduler] interval trigger %d (agent %s) not enqueued; retries next tick", tr.ID, tr.AgentKey)
		}
	}
}

// fireFindings fires on_finding triggers for findings above the persisted
// watermark (monotonic node id → no double-fire across restarts).
func (sc *Scheduler) fireFindings(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnFinding {
			want = append(want, tr)
		}
	}
	last, _ := strconv.ParseInt(sc.mustState(schedKeyLastFinding), 10, 64)
	events, err := sc.pg.NewFindingsSince(last)
	if err != nil {
		log.Printf("[scheduler] new findings since %d: %v", last, err)
		return
	}
	if len(events) == 0 {
		return
	}
	// Advance the watermark whether or not any on_finding trigger is active: a
	// finding fires only for triggers live at the moment it appears. Otherwise a
	// trigger enabled later would replay the entire historical backlog at once.
	// SV-4: advance only past events whose fires were all enqueued (outbox) or
	// fired (inline fallback); stop at the first failure so the event retries
	// next tick instead of being lost.
	advanced := scanAdvance(events, last,
		func(e db.TaskEvent) int64 { return e.NodeID },
		func(e db.TaskEvent) []triggerFire {
			if len(want) == 0 {
				return nil
			}
			msgCtx := fmt.Sprintf("\n\n[This run was triggered by a finding in the task]\nFinding: [%s/%s] %s",
				e.VulnClass, e.Severity, e.Summary)
			fires := make([]triggerFire, 0, len(want))
			for _, tr := range want {
				fires = append(fires, triggerFire{
					Key: fmt.Sprintf("%d:finding:%d", tr.ID, e.NodeID),
					Payload: schedulerFirePayload{
						TriggerID: tr.ID, Kind: "finding", AgentKey: tr.AgentKey,
						Title: fmt.Sprintf("finding trigger · task#%d", e.TaskID), Message: tr.FindingMessage + msgCtx,
						TaskID: e.TaskID, Mergeable: true, TaskDesc: e.TaskDesc, TaskGoal: e.TaskGoal,
					},
				})
			}
			return fires
		}, sc.dispatchFires)
	sc.advanceWatermarkLogged(schedKeyLastFinding, last, advanced)
}

// fireGoals fires on_goal_met triggers for met goals not yet in the fired set.
func (sc *Scheduler) fireGoals(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnGoalMet {
			want = append(want, tr)
		}
	}
	events, err := sc.pg.MetGoals()
	if err != nil {
		log.Printf("[scheduler] met goals: %v", err)
		return
	}
	if len(events) == 0 {
		return
	}
	// Mark goals as consumed whether or not a trigger is active, so enabling an
	// on_goal_met trigger later doesn't replay every already-met goal.
	// SV-4: mark consumed only after every fire for that goal was enqueued
	// (outbox) or fired (inline fallback).
	fired := sc.firedGoalSet()
	changed := false
	for _, e := range events {
		if fired[e.NodeID] {
			continue
		}
		if len(want) > 0 {
			msgCtx := fmt.Sprintf("\n\n[This run was triggered by the task meeting a goal]\nGoal met: %s", e.Summary)
			fires := make([]triggerFire, 0, len(want))
			for _, tr := range want {
				fires = append(fires, triggerFire{
					Key: fmt.Sprintf("%d:goal:%d", tr.ID, e.NodeID),
					Payload: schedulerFirePayload{
						TriggerID: tr.ID, Kind: "goal", AgentKey: tr.AgentKey,
						Title: fmt.Sprintf("goal trigger · task#%d", e.TaskID), Message: tr.GoalMessage + msgCtx,
						TaskID: e.TaskID, Mergeable: true, TaskDesc: e.TaskDesc, TaskGoal: e.TaskGoal,
					},
				})
			}
			if !sc.dispatchFires(fires) {
				log.Printf("[scheduler] goal event %d not fully enqueued; left unconsumed for retry", e.NodeID)
				break
			}
		}
		fired[e.NodeID] = true
		changed = true
	}
	if changed {
		sc.saveFiredGoalSet(fired)
	}
}

// fireTaskTimeouts fires on_task_timeout triggers for tasks that newly reached
// status='timeout' above the persisted watermark (task id → no double-fire).
func (sc *Scheduler) fireTaskTimeouts(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnTaskTimeout {
			want = append(want, tr)
		}
	}
	last, _ := strconv.ParseInt(sc.mustState(schedKeyLastTimeout), 10, 64)
	events, err := sc.pg.TimedOutTasksSince(last)
	if err != nil {
		log.Printf("[scheduler] timed-out tasks since %d: %v", last, err)
		return
	}
	if len(events) == 0 {
		return
	}
	// Advance the watermark even with no active trigger — see fireFindings.
	// SV-4: only past fully enqueued events.
	advanced := scanAdvance(events, last,
		func(e db.TaskEvent) int64 { return e.NodeID },
		func(e db.TaskEvent) []triggerFire {
			if len(want) == 0 {
				return nil
			}
			msgCtx := "\n\n[This run was triggered by the task timing out]"
			fires := make([]triggerFire, 0, len(want))
			for _, tr := range want {
				fires = append(fires, triggerFire{
					Key: fmt.Sprintf("%d:task_timeout:%d", tr.ID, e.NodeID),
					Payload: schedulerFirePayload{
						TriggerID: tr.ID, Kind: "task_timeout", AgentKey: tr.AgentKey,
						Title: fmt.Sprintf("timeout trigger · task#%d", e.TaskID), Message: tr.TaskTimeoutMessage + msgCtx,
						TaskID: e.TaskID, Mergeable: true, TaskDesc: e.TaskDesc, TaskGoal: e.TaskGoal,
					},
				})
			}
			return fires
		}, sc.dispatchFires)
	sc.advanceWatermarkLogged(schedKeyLastTimeout, last, advanced)
}

// fireTaskCreates fires on_task_create triggers for tasks newly created above the
// persisted watermark (task id → no double-fire across restarts).
func (sc *Scheduler) fireTaskCreates(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnTaskCreate {
			want = append(want, tr)
		}
	}
	last, _ := strconv.ParseInt(sc.mustState(schedKeyLastTaskCreate), 10, 64)
	events, err := sc.pg.NewTasksSince(last)
	if err != nil {
		log.Printf("[scheduler] new tasks since %d: %v", last, err)
		return
	}
	if len(events) == 0 {
		return
	}
	// Advance the watermark even with no active trigger — see fireFindings.
	// SV-4: only past fully enqueued events.
	advanced := scanAdvance(events, last,
		func(e db.TaskEvent) int64 { return e.NodeID },
		func(e db.TaskEvent) []triggerFire {
			if len(want) == 0 {
				return nil
			}
			msgCtx := "\n\n[This run was triggered by task creation]"
			fires := make([]triggerFire, 0, len(want))
			for _, tr := range want {
				fires = append(fires, triggerFire{
					Key: fmt.Sprintf("%d:task_create:%d", tr.ID, e.NodeID),
					Payload: schedulerFirePayload{
						TriggerID: tr.ID, Kind: "task_create", AgentKey: tr.AgentKey,
						Title: fmt.Sprintf("task create trigger · task#%d", e.TaskID), Message: tr.TaskCreateMessage + msgCtx,
						TaskID: e.TaskID, Mergeable: true, TaskDesc: e.TaskDesc, TaskGoal: e.TaskGoal,
					},
				})
			}
			return fires
		}, sc.dispatchFires)
	sc.advanceWatermarkLogged(schedKeyLastTaskCreate, last, advanced)
}

// fireToolCalls fires on_tool_call triggers for tool calls (tool_result rows) above
// the persisted watermark whose tool name is in the trigger's selected set. The fire
// message carries the task id/desc/goal + tool name + (truncated) input & output.
func (sc *Scheduler) fireToolCalls(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnToolCall && len(tr.ToolNames) > 0 {
			want = append(want, tr)
		}
	}
	last, _ := strconv.ParseInt(sc.mustState(schedKeyLastToolCall), 10, 64)
	events, err := sc.pg.NewToolCallsSince(last)
	if err != nil {
		log.Printf("[scheduler] new tool calls since %d: %v", last, err)
		return
	}
	if len(events) == 0 {
		return
	}
	// Advance the watermark even with no active trigger — see fireFindings.
	// SV-4: only past fully enqueued events.
	dedupToolFire := map[string]bool{}
	advanced := scanAdvance(events, last,
		func(e db.TaskEvent) int64 { return e.NodeID },
		func(e db.TaskEvent) []triggerFire {
			if len(want) == 0 {
				return nil
			}
			// A failed finding write or mobile handoff has nothing to trigger downstream.
			if e.ToolIsErr && (e.Tool == "report_finding" || e.Tool == "request_mobile_pentest" || e.Tool == requestDeepReconToolName) {
				return nil
			}
			errTag := ""
			if e.ToolIsErr {
				errTag = "[error] "
			}
			msgCtx := fmt.Sprintf("\n\n[This run was triggered by a tool call]\nTool: %s\nInput: %s\nOutput: %s%s",
				e.Tool, trunc(e.ToolInput, 1500), errTag, trunc(e.ToolOutput, 1500))
			var fires []triggerFire
			for _, tr := range want {
				if !containsFold(tr.ToolNames, e.Tool) {
					continue
				}
				// Collapse duplicate request_mobile_pentest triggers for the same task
				// arriving in the same poll window so two mobile-pentest agents never
				// race over the same cloud device.
				if (strings.EqualFold(e.Tool, "request_mobile_pentest") || strings.EqualFold(e.Tool, requestDeepReconToolName)) && e.TaskID > 0 {
					dk := fmt.Sprintf("%s|%s|%d", tr.AgentKey, strings.ToLower(e.Tool), e.TaskID)
					if dedupToolFire[dk] {
						continue
					}
					dedupToolFire[dk] = true
				}
				fires = append(fires, triggerFire{
					Key: fmt.Sprintf("%d:tool_call:%d", tr.ID, e.NodeID),
					Payload: schedulerFirePayload{
						TriggerID: tr.ID, Kind: "tool_call", AgentKey: tr.AgentKey,
						Title: fmt.Sprintf("tool trigger · %s · task#%d", e.Tool, e.TaskID), Message: tr.ToolCallMessage + msgCtx,
						TaskID: e.TaskID, Mergeable: true, TaskDesc: e.TaskDesc, TaskGoal: e.TaskGoal,
					},
				})
			}
			return fires
		}, sc.dispatchFires)
	sc.advanceWatermarkLogged(schedKeyLastToolCall, last, advanced)
}

// containsFold reports whether name is in set (case-insensitive).
func containsFold(set []string, name string) bool {
	for _, s := range set {
		if strings.EqualFold(s, name) {
			return true
		}
	}
	return false
}

// trunc caps s to max runes, appending an ellipsis + original length when cut.
func trunc(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + fmt.Sprintf("…(truncated, %d characters total)", len(r))
}

// setStateLogged persists scheduler state and logs failures instead of
// swallowing them (SV-17): a failed watermark write otherwise looks exactly
// like progress and the next tick silently re-fires or loses events.
func (sc *Scheduler) setStateLogged(key, val string) {
	if err := sc.pg.SetSchedState(key, val); err != nil {
		log.Printf("[scheduler] SetSchedState(%s=%s): %v", key, val, err)
	}
}

// advanceWatermarkLogged persists a watermark only when it actually moved.
func (sc *Scheduler) advanceWatermarkLogged(key string, last, advanced int64) {
	if advanced > last {
		sc.setStateLogged(key, strconv.FormatInt(advanced, 10))
	}
}

func (sc *Scheduler) mustState(key string) string {
	v, err := sc.pg.GetSchedState(key)
	if err != nil {
		log.Printf("[scheduler] GetSchedState(%s): %v", key, err)
	}
	return v
}

func (sc *Scheduler) firedGoalSet() map[int64]bool {
	out := map[int64]bool{}
	raw := sc.mustState(schedKeyFiredGoals)
	if raw == "" {
		return out
	}
	var ids []int64
	if json.Unmarshal([]byte(raw), &ids) == nil {
		for _, id := range ids {
			out[id] = true
		}
	}
	return out
}

func (sc *Scheduler) saveFiredGoalSet(set map[int64]bool) {
	ids := make([]int64, 0, len(set))
	for id := range set {
		ids = append(ids, id)
	}
	b, _ := json.Marshal(ids)
	if err := sc.pg.SetSchedState(schedKeyFiredGoals, string(b)); err != nil {
		log.Printf("[scheduler] save fired goals failed: %v", err)
	}
}
