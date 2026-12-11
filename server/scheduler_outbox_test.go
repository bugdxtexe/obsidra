package server

import (
	"errors"
	"fmt"
	"testing"
)

// fakeSchedulerOutbox is an in-memory schedulerOutboxIface for PG-free tests.
// MarkSchedulerEventFired deletes the row, modelling the delete-on-mark outbox
// semantics; the scheduler's replayedKeys guard keeps scans correct under that
// modelling (and under mark-in-place semantics).
type fakeSchedulerOutbox struct {
	rows     map[string]schedulerEventRow
	order    []string
	failKeys map[string]bool
	enqueues int
}

func newFakeSchedulerOutbox() *fakeSchedulerOutbox {
	return &fakeSchedulerOutbox{rows: map[string]schedulerEventRow{}, failKeys: map[string]bool{}}
}

func (f *fakeSchedulerOutbox) EnqueueSchedulerEvent(key, kind, payload string) (bool, error) {
	f.enqueues++
	if f.failKeys[key] {
		return false, errors.New("outbox unavailable")
	}
	if _, ok := f.rows[key]; ok {
		return false, nil
	}
	f.rows[key] = schedulerEventRow{Key: key, Kind: kind, Payload: payload}
	f.order = append(f.order, key)
	return true, nil
}

func (f *fakeSchedulerOutbox) PendingSchedulerEvents(limit int) ([]schedulerEventRow, error) {
	var out []schedulerEventRow
	for _, k := range f.order {
		if row, ok := f.rows[k]; ok {
			out = append(out, row)
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (f *fakeSchedulerOutbox) MarkSchedulerEventFired(key string) error {
	delete(f.rows, key)
	return nil
}

func (f *fakeSchedulerOutbox) DeleteSchedulerEvent(key string) error {
	delete(f.rows, key)
	return nil
}

func (f *fakeSchedulerOutbox) pending() int { return len(f.rows) }

func testFirePayload(triggerID int64) schedulerFirePayload {
	return schedulerFirePayload{
		TriggerID: triggerID, Kind: "finding", AgentKey: "hunter",
		Title: "finding trigger · task#7", Message: "new finding", TaskID: 7,
		Mergeable: true, TaskDesc: "desc", TaskGoal: "goal",
	}
}

// SV-4: dispatching the same trigger+event key twice must leave exactly one
// pending outbox row (insert-if-absent dedup), and both dispatches report the
// fire as ensured so the scan can advance its watermark.
func TestSchedulerOutboxDispatchDedupsSameKey(t *testing.T) {
	ob := newFakeSchedulerOutbox()
	sc := &Scheduler{outbox: ob}
	fire := triggerFire{Key: "3:finding:42", Payload: testFirePayload(3)}

	if !sc.dispatchFires([]triggerFire{fire}) {
		t.Fatal("first dispatch not ensured")
	}
	if !sc.dispatchFires([]triggerFire{fire}) {
		t.Fatal("second dispatch (dedup hit) not ensured")
	}
	if ob.pending() != 1 {
		t.Fatalf("pending = %d, want 1 (same key enqueued twice)", ob.pending())
	}
}

// SV-4: an event enqueued before a crash (enqueued, never fired) must be fired
// by replay, marked fired, and not fired again by a second replay.
func TestSchedulerReplayFiresUnmarkedEvents(t *testing.T) {
	ob := newFakeSchedulerOutbox()
	p := testFirePayload(3)
	body, err := encodeSchedulerFirePayload(p)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if _, err := ob.EnqueueSchedulerEvent("3:finding:42", "finding", body); err != nil {
		t.Fatalf("seed enqueue: %v", err)
	}

	var calls []schedulerFirePayload
	sc := &Scheduler{outbox: ob, startRunFn: func(agentKey, title, message string, taskID int64, mergeable bool, taskDesc, taskGoal string) bool {
		calls = append(calls, schedulerFirePayload{AgentKey: agentKey, Title: title, Message: message, TaskID: taskID, Mergeable: mergeable, TaskDesc: taskDesc, TaskGoal: taskGoal})
		return true
	}}

	if n := sc.replayPendingSchedulerEvents(100); n != 1 {
		t.Fatalf("replay fired %d, want 1", n)
	}
	if len(calls) != 1 || calls[0].AgentKey != "hunter" || calls[0].TaskID != 7 || !calls[0].Mergeable || calls[0].TaskGoal != "goal" {
		t.Fatalf("replay fired wrong payload: %+v", calls)
	}
	if ob.pending() != 0 {
		t.Fatalf("pending after replay = %d, want 0 (marked fired)", ob.pending())
	}
	if n := sc.replayPendingSchedulerEvents(100); n != 0 || len(calls) != 1 {
		t.Fatalf("second replay fired %d (calls=%d), want 0/1 — marked events must not re-fire", n, len(calls))
	}
}

// SV-4: the watermark must not advance past an event whose fire could not be
// enqueued; it advances again once the outbox accepts the enqueue.
func TestSchedulerWatermarkStaysBehindUnenqueuedEvent(t *testing.T) {
	ob := newFakeSchedulerOutbox()
	ob.failKeys["3:finding:2"] = true
	sc := &Scheduler{outbox: ob}

	events := []int64{1, 2, 3}
	firesFor := func(id int64) []triggerFire {
		return []triggerFire{{Key: fmt.Sprintf("3:finding:%d", id), Payload: testFirePayload(3)}}
	}
	advanced := scanAdvance(events, 0, func(id int64) int64 { return id }, firesFor, sc.dispatchFires)
	if advanced != 1 {
		t.Fatalf("advanced = %d, want 1 (stop at unenqueued event 2)", advanced)
	}
	if ob.pending() != 1 {
		t.Fatalf("pending = %d, want 1 (only event 1 enqueued)", ob.pending())
	}

	delete(ob.failKeys, "3:finding:2")
	advanced = scanAdvance(events[1:], advanced, func(id int64) int64 { return id }, firesFor, sc.dispatchFires)
	if advanced != 3 {
		t.Fatalf("advanced after recovery = %d, want 3", advanced)
	}
}

// Pass-2 fallback: with no outbox (db seam not yet available), dispatch fires
// inline exactly as before and reports the fire result.
func TestSchedulerDispatchFallbackFiresInline(t *testing.T) {
	var calls int
	sc := &Scheduler{startRunFn: func(string, string, string, int64, bool, string, string) bool {
		calls++
		return true
	}}
	fire := triggerFire{Key: "3:finding:42", Payload: testFirePayload(3)}
	if !sc.dispatchFires([]triggerFire{fire}) {
		t.Fatal("fallback dispatch not ensured")
	}
	if calls != 1 {
		t.Fatalf("inline fires = %d, want 1", calls)
	}
	if n := sc.replayPendingSchedulerEvents(10); n != 0 {
		t.Fatalf("replay without outbox fired %d, want 0", n)
	}
}

// A fire that can never be enqueued (agent gone / queue permanently refusing)
// must not sit in the outbox firing — and failing — forever: after the replay
// cap it is deleted so one poison event cannot spam every tick.
func TestSchedulerReplayPoisonEventDeletedAfterCap(t *testing.T) {
	ob := newFakeSchedulerOutbox()
	body, _ := encodeSchedulerFirePayload(testFirePayload(3))
	if _, err := ob.EnqueueSchedulerEvent("3:finding:42", "finding", body); err != nil {
		t.Fatalf("seed: %v", err)
	}
	sc := &Scheduler{outbox: ob, startRunFn: func(string, string, string, int64, bool, string, string) bool {
		return false
	}}
	for i := 0; i < schedulerReplayMaxFails+2; i++ {
		sc.replayPendingSchedulerEvents(10)
	}
	if ob.pending() != 0 {
		t.Fatalf("poison event still pending after cap; pending=%d", ob.pending())
	}
}
