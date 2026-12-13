package server

import (
	"fmt"
	"testing"
	"time"

	"obsidra/db"
)

// P1-14: task timeouts are consumed per task+episode from a persisted
// fired-set (fired_timeouts), not from a max-task-id watermark. Tasks time
// out in deadline order, so a watermark that advanced past a newer task
// permanently skipped an older task timing out later. Fires still go
// through the SV-4 outbox (see dispatchTaskTimeouts). These tests drive
// dispatchTaskTimeouts + the fake outbox directly, carrying the returned
// consumed set across ticks/restarts the way fireTaskTimeouts persists it
// in scheduler_state.

func timeoutTrigger() *db.AgentTrigger {
	return &db.AgentTrigger{
		ID: 3, AgentKey: "hunter", OnTaskTimeout: true,
		TaskTimeoutMessage: "a task timed out",
	}
}

func timeoutEvent(taskID int64, completedAt time.Time) db.TaskEvent {
	return db.TaskEvent{
		NodeID: taskID, TaskID: taskID,
		TaskDesc: "desc", TaskGoal: "goal", CompletedAt: completedAt,
	}
}

func timeoutKey(taskID int64, completedAt time.Time) string {
	return fmt.Sprintf("3:task_timeout:%d:%d", taskID, completedAt.UnixNano())
}

// timeoutTestScheduler builds a Scheduler over ob recording fired task ids.
func timeoutTestScheduler(ob *fakeSchedulerOutbox, calls *[]int64) *Scheduler {
	return &Scheduler{outbox: ob, startRunFn: func(agentKey, title, message string, taskID int64, mergeable bool, taskDesc, taskGoal string) bool {
		*calls = append(*calls, taskID)
		return true
	}}
}

// timeoutTick simulates one scheduler step() for the timeout scan: fresh
// per-tick replayedKeys, dispatch (enqueue via outbox), then replay fires.
func timeoutTick(sc *Scheduler, events []db.TaskEvent, fired map[int64]int64, want []*db.AgentTrigger) (map[int64]int64, bool) {
	sc.replayedKeys = map[string]bool{}
	consumed, changed := sc.dispatchTaskTimeouts(events, fired, want)
	sc.replayPendingSchedulerEvents(100)
	return consumed, changed
}

func assertTimeoutCalls(t *testing.T, got []int64, want ...int64) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("fired task ids = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("fired task ids = %v, want %v", got, want)
		}
	}
}

var (
	timeoutEpA = time.Date(2026, 12, 13, 1, 0, 0, 0, time.UTC)
	timeoutEpB = time.Date(2026, 12, 13, 2, 0, 0, 0, time.UTC)
)

// P1-14 core regression: the newer task (12) times out and fires first,
// advancing the old watermark past the older task (10); when 10 times out
// later it must still fire — exactly once — and neither may fire again on
// later scans.
func TestSchedulerTimeoutOlderTaskFiresAfterNewer(t *testing.T) {
	ob := newFakeSchedulerOutbox()
	var calls []int64
	sc := timeoutTestScheduler(ob, &calls)
	want := []*db.AgentTrigger{timeoutTrigger()}

	ev12 := timeoutEvent(12, timeoutEpA)
	ev10 := timeoutEvent(10, timeoutEpB)

	// Newer task times out first and fires.
	consumed, changed := timeoutTick(sc, []db.TaskEvent{ev12}, map[int64]int64{}, want)
	if !changed {
		t.Fatal("tick1: consumed set unchanged, want task 12 recorded")
	}
	assertTimeoutCalls(t, calls, 12)

	// Older task times out later. TimedOutTasks returns both (id order);
	// 12 is already consumed, 10 is not — the watermark would have
	// skipped 10 forever (10 <= 12).
	consumed, changed = timeoutTick(sc, []db.TaskEvent{ev10, ev12}, consumed, want)
	if !changed {
		t.Fatal("tick2: consumed set unchanged, want task 10 recorded")
	}
	assertTimeoutCalls(t, calls, 12, 10)
	if consumed[10] != timeoutEpB.UnixNano() || consumed[12] != timeoutEpA.UnixNano() {
		t.Fatalf("consumed = %v, want both episodes recorded", consumed)
	}

	// Rescan: no double-fire for either task.
	consumed, changed = timeoutTick(sc, []db.TaskEvent{ev10, ev12}, consumed, want)
	if changed {
		t.Fatal("tick3: consumed set changed on rescan, want steady state")
	}
	assertTimeoutCalls(t, calls, 12, 10)
	if ob.pending() != 0 {
		t.Fatalf("pending = %d, want 0", ob.pending())
	}
}

// Restart with the consumed set persisted: a fresh Scheduler (empty
// in-process state) over the same store must not re-fire any timeout.
func TestSchedulerTimeoutRestartDedupPersistedSet(t *testing.T) {
	ob := newFakeSchedulerOutbox()
	var calls1 []int64
	sc1 := timeoutTestScheduler(ob, &calls1)
	want := []*db.AgentTrigger{timeoutTrigger()}
	events := []db.TaskEvent{timeoutEvent(10, timeoutEpB), timeoutEvent(12, timeoutEpA)}

	consumed, _ := timeoutTick(sc1, events, map[int64]int64{}, want)
	assertTimeoutCalls(t, calls1, 10, 12)

	// Restart: brand-new Scheduler, consumed set loaded from scheduler_state.
	var calls2 []int64
	sc2 := timeoutTestScheduler(ob, &calls2)
	consumed2, changed := timeoutTick(sc2, events, consumed, want)
	if changed {
		t.Fatal("restart tick rewrote consumed set, want unchanged (all episodes already consumed)")
	}
	if len(consumed2) != 2 {
		t.Fatalf("restart consumed = %v, want both episodes retained", consumed2)
	}
	assertTimeoutCalls(t, calls2)
	assertTimeoutCalls(t, calls1, 10, 12)
}

// Restart after the crash window the set cannot cover alone: the fire was
// enqueued and fired (outbox row marked fired+retained) but the consumed
// set save was lost. The fresh instance re-dispatching the same episode
// key must dedup against the retained fired row — ensured, no re-fire —
// and then record the episode so later scans skip it by set.
func TestSchedulerTimeoutRestartDedupBeforeSetSave(t *testing.T) {
	ob := newFakeSchedulerOutbox()
	var calls1 []int64
	sc1 := timeoutTestScheduler(ob, &calls1)
	want := []*db.AgentTrigger{timeoutTrigger()}
	ev := timeoutEvent(12, timeoutEpA)
	key := timeoutKey(12, timeoutEpA)

	// Fire lands; consumed set returned but deliberately discarded
	// (crash between outbox fire/mark and the set save).
	timeoutTick(sc1, []db.TaskEvent{ev}, map[int64]int64{}, want)
	assertTimeoutCalls(t, calls1, 12)
	if ob.firedAtOf(key) == nil {
		t.Fatal("outbox row not retained as fired (dedup evidence lost)")
	}

	var calls2 []int64
	sc2 := timeoutTestScheduler(ob, &calls2)
	consumed, changed := timeoutTick(sc2, []db.TaskEvent{ev}, map[int64]int64{}, want)
	if !changed || consumed[12] != timeoutEpA.UnixNano() {
		t.Fatalf("restart consumed=%v changed=%v, want episode recorded via dedup", consumed, changed)
	}
	assertTimeoutCalls(t, calls2)
	assertTimeoutCalls(t, calls1, 12)
	if ob.pending() != 0 {
		t.Fatalf("pending = %d, want 0 (fired row retained, not pending)", ob.pending())
	}
}

// SV-4: a dispatch failure leaves that episode unconsumed for retry next
// tick and does not block other tasks (no watermark to hold back);
// the retry fires it exactly once — at-least-once, no loss, no double-fire.
func TestSchedulerTimeoutFailureRetriesWithoutBlockingOthers(t *testing.T) {
	ob := newFakeSchedulerOutbox()
	var calls []int64
	sc := timeoutTestScheduler(ob, &calls)
	want := []*db.AgentTrigger{timeoutTrigger()}
	ev10 := timeoutEvent(10, timeoutEpA)
	ev12 := timeoutEvent(12, timeoutEpB)
	key10 := timeoutKey(10, timeoutEpA)

	ob.failKeys[key10] = true
	consumed, _ := timeoutTick(sc, []db.TaskEvent{ev10, ev12}, map[int64]int64{}, want)
	assertTimeoutCalls(t, calls, 12) // 10 failed to enqueue; 12 still fired
	if _, ok := consumed[12]; !ok {
		t.Fatalf("consumed = %v, want task 12 recorded", consumed)
	}
	if _, ok := consumed[10]; ok {
		t.Fatalf("consumed = %v, want failed task 10 left unconsumed", consumed)
	}

	delete(ob.failKeys, key10)
	consumed, _ = timeoutTick(sc, []db.TaskEvent{ev10, ev12}, consumed, want)
	assertTimeoutCalls(t, calls, 12, 10)
	if _, ok := consumed[10]; !ok {
		t.Fatalf("consumed = %v, want task 10 recorded after retry", consumed)
	}

	// Steady state: neither fires again.
	timeoutTick(sc, []db.TaskEvent{ev10, ev12}, consumed, want)
	assertTimeoutCalls(t, calls, 12, 10)
}

// Revival (ARTEX newTaskTimeouts semantics): a task that leaves
// status='timeout' drops out of the consumed set, and its next timeout —
// a new completed_at episode, even if no tick observed the revived
// interval — fires again under a new outbox dedup key.
func TestSchedulerTimeoutRevivalSecondEpisodeFiresAgain(t *testing.T) {
	ob := newFakeSchedulerOutbox()
	var calls []int64
	sc := timeoutTestScheduler(ob, &calls)
	want := []*db.AgentTrigger{timeoutTrigger()}

	consumed, _ := timeoutTick(sc, []db.TaskEvent{timeoutEvent(10, timeoutEpA)}, map[int64]int64{}, want)
	assertTimeoutCalls(t, calls, 10)

	// Revive + re-timeout between ticks: stamp differs, so the episode is
	// fresh even though the set still holds the old one.
	consumed, changed := timeoutTick(sc, []db.TaskEvent{timeoutEvent(10, timeoutEpB)}, consumed, want)
	if !changed || consumed[10] != timeoutEpB.UnixNano() {
		t.Fatalf("second episode consumed=%v changed=%v, want new stamp recorded", consumed, changed)
	}
	assertTimeoutCalls(t, calls, 10, 10)
	if ob.firedAtOf(timeoutKey(10, timeoutEpA)) == nil || ob.firedAtOf(timeoutKey(10, timeoutEpB)) == nil {
		t.Fatal("both episode rows should be retained as fired under distinct keys")
	}

	// Observed revival (no longer timed out): episode pruned from the set.
	consumed, changed = timeoutTick(sc, nil, consumed, want)
	if !changed || len(consumed) != 0 {
		t.Fatalf("revived tick consumed=%v changed=%v, want pruned empty set", consumed, changed)
	}
	assertTimeoutCalls(t, calls, 10, 10)
}

// No live on_task_timeout trigger: episodes are consumed silently (the
// watermark's old semantics), so enabling a trigger later does not replay
// the backlog.
func TestSchedulerTimeoutNoTriggerConsumesSilently(t *testing.T) {
	ob := newFakeSchedulerOutbox()
	var calls []int64
	sc := timeoutTestScheduler(ob, &calls)
	events := []db.TaskEvent{timeoutEvent(10, timeoutEpA), timeoutEvent(12, timeoutEpB)}

	consumed, changed := timeoutTick(sc, events, map[int64]int64{}, nil)
	if !changed || len(consumed) != 2 {
		t.Fatalf("consumed=%v changed=%v, want both episodes consumed", consumed, changed)
	}
	assertTimeoutCalls(t, calls)
	if ob.pending() != 0 || ob.enqueues != 0 {
		t.Fatalf("pending=%d enqueues=%d, want no outbox activity with no trigger", ob.pending(), ob.enqueues)
	}

	// Trigger enabled later: backlog stays consumed.
	timeoutTick(sc, events, consumed, []*db.AgentTrigger{timeoutTrigger()})
	assertTimeoutCalls(t, calls)
}

// init() migration seeding: with a legacy watermark only episodes at/below
// it are seeded (above may be unscanned pending timeouts and must fire);
// without one (fresh install) all current timeouts are seeded.
func TestSchedulerTimeoutSeedSetMigration(t *testing.T) {
	events := []db.TaskEvent{
		timeoutEvent(10, timeoutEpA),
		timeoutEvent(12, timeoutEpA),
		timeoutEvent(600, timeoutEpB),
	}

	set := seedFiredTimeoutSet(events, 500, true)
	if len(set) != 2 || set[10] != timeoutEpA.UnixNano() || set[12] != timeoutEpA.UnixNano() {
		t.Fatalf("legacy-watermark seed = %v, want only tasks 10,12", set)
	}
	if _, ok := set[600]; ok {
		t.Fatal("task 600 above legacy watermark seeded, want left for first scan to fire")
	}

	set = seedFiredTimeoutSet(events, 0, false)
	if len(set) != 3 || set[600] != timeoutEpB.UnixNano() {
		t.Fatalf("fresh seed = %v, want all current timeouts", set)
	}

	if set = seedFiredTimeoutSet(nil, 500, true); len(set) != 0 {
		t.Fatalf("empty seed = %v, want empty", set)
	}
}
