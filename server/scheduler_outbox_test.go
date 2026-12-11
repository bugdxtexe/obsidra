package server

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

// fakeSchedulerOutbox is an in-memory schedulerOutboxIface for PG-free tests.
// A successful fire now DELETES the row (pass-4 SV-4); MarkSchedulerEventFired
// is only the fallback when the delete fails. Mark moves the row to firedRows
// (stamped now) so the GC sweep has aged history to delete; Delete removes it
// outright. Call logs let tests pin the delete-first ordering.
// Pass-5 SV-4: ClaimSchedulerEvent mirrors the db lease (schema v50) in
// miniature — a fresh claim blocks a second claim until the lease ages out;
// claimedAt is cleared when the row leaves pending (delete/mark).
type fakeSchedulerOutbox struct {
	rows        map[string]schedulerEventRow
	order       []string
	failKeys    map[string]bool
	failDelete  map[string]bool
	failMark    map[string]bool
	failClaim   map[string]bool
	deleteCalls []string
	markCalls   []string
	claimCalls  []string
	claimedAt   map[string]time.Time
	firedRows   map[string]time.Time
	gcCutoffs   []time.Time
	gcErr       error
	enqueues    int
}

func newFakeSchedulerOutbox() *fakeSchedulerOutbox {
	return &fakeSchedulerOutbox{
		rows:       map[string]schedulerEventRow{},
		failKeys:   map[string]bool{},
		failDelete: map[string]bool{},
		failMark:   map[string]bool{},
		failClaim:  map[string]bool{},
		claimedAt:  map[string]time.Time{},
		firedRows:  map[string]time.Time{},
	}
}

func (f *fakeSchedulerOutbox) ClaimSchedulerEvent(key string, lease time.Duration) (bool, error) {
	f.claimCalls = append(f.claimCalls, key)
	if f.failClaim[key] {
		return false, errors.New("claim unavailable")
	}
	if _, ok := f.rows[key]; !ok {
		return false, nil // missing/fired row: UPDATE affects 0 rows
	}
	if at, ok := f.claimedAt[key]; ok && time.Since(at) < lease {
		return false, nil // fresh claim held by another replica
	}
	f.claimedAt[key] = time.Now()
	return true, nil
}

// expireClaims ages every claim past any lease (test helper: simulates the
// 60s lease lapsing between replay attempts without sleeping).
func (f *fakeSchedulerOutbox) expireClaims() {
	past := time.Now().Add(-time.Hour)
	for k := range f.claimedAt {
		f.claimedAt[k] = past
	}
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
	f.markCalls = append(f.markCalls, key)
	if f.failMark[key] {
		return errors.New("mark unavailable")
	}
	delete(f.rows, key)
	delete(f.claimedAt, key)
	f.firedRows[key] = time.Now()
	return nil
}

func (f *fakeSchedulerOutbox) DeleteSchedulerEvent(key string) error {
	f.deleteCalls = append(f.deleteCalls, key)
	if f.failDelete[key] {
		return errors.New("delete unavailable")
	}
	delete(f.rows, key)
	delete(f.claimedAt, key)
	return nil
}

func (f *fakeSchedulerOutbox) DeleteFiredSchedulerEvents(before time.Time) (int64, error) {
	f.gcCutoffs = append(f.gcCutoffs, before)
	if f.gcErr != nil {
		return 0, f.gcErr
	}
	var n int64
	for k, ts := range f.firedRows {
		if ts.Before(before) {
			delete(f.firedRows, k)
			n++
		}
	}
	return n, nil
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

// SV-4 pass-4 (a): a successful replay fire must DELETE the outbox row (not
// mark it), so no fired row lingers for a later duplicate window. Mark is
// only a fallback when the delete fails.
func TestSchedulerReplayDeletesOnSuccessfulFire(t *testing.T) {
	ob := newFakeSchedulerOutbox()
	body, _ := encodeSchedulerFirePayload(testFirePayload(3))
	if _, err := ob.EnqueueSchedulerEvent("3:finding:42", "finding", body); err != nil {
		t.Fatalf("seed enqueue: %v", err)
	}
	sc := &Scheduler{outbox: ob, startRunFn: func(string, string, string, int64, bool, string, string) bool {
		return true
	}}
	if n := sc.replayPendingSchedulerEvents(100); n != 1 {
		t.Fatalf("replay fired %d, want 1", n)
	}
	if len(ob.deleteCalls) != 1 || ob.deleteCalls[0] != "3:finding:42" {
		t.Fatalf("deleteCalls = %v, want [3:finding:42] (delete on successful fire)", ob.deleteCalls)
	}
	if len(ob.markCalls) != 0 {
		t.Fatalf("markCalls = %v, want none when delete succeeds", ob.markCalls)
	}
	if ob.pending() != 0 {
		t.Fatalf("pending after replay = %d, want 0", ob.pending())
	}
}

// SV-4 pass-4 (a): when the delete fails, replay falls back to marking the
// event fired so it still leaves the pending set instead of re-firing every
// tick.
func TestSchedulerReplayDeleteFailureFallsBackToMark(t *testing.T) {
	ob := newFakeSchedulerOutbox()
	ob.failDelete["3:finding:42"] = true
	body, _ := encodeSchedulerFirePayload(testFirePayload(3))
	if _, err := ob.EnqueueSchedulerEvent("3:finding:42", "finding", body); err != nil {
		t.Fatalf("seed enqueue: %v", err)
	}
	sc := &Scheduler{outbox: ob, startRunFn: func(string, string, string, int64, bool, string, string) bool {
		return true
	}}
	if n := sc.replayPendingSchedulerEvents(100); n != 1 {
		t.Fatalf("replay fired %d, want 1 (mark fallback counts as fired)", n)
	}
	if len(ob.deleteCalls) != 1 {
		t.Fatalf("deleteCalls = %v, want one delete attempt", ob.deleteCalls)
	}
	if len(ob.markCalls) != 1 || ob.markCalls[0] != "3:finding:42" {
		t.Fatalf("markCalls = %v, want [3:finding:42] fallback", ob.markCalls)
	}
	if ob.pending() != 0 {
		t.Fatalf("pending after mark fallback = %d, want 0", ob.pending())
	}
}

// SV-4 pass-5: if BOTH delete and mark fail after a successful fire, the row
// stays pending — but this process recorded the fire in its recent-fired
// map, so the next replay deletes the row WITHOUT re-firing. (Pass-4
// expected a duplicate fire here; the claim lease + recent-fired dedup
// close the in-process half of that window. The cross-restart half —
// crash between fire-return and retire, losing the in-memory map —
// remains documented in scheduler_outbox.go.)
func TestSchedulerReplayDeleteAndMarkFailureDedupedByRecentFired(t *testing.T) {
	ob := newFakeSchedulerOutbox()
	ob.failDelete["3:finding:42"] = true
	ob.failMark["3:finding:42"] = true
	body, _ := encodeSchedulerFirePayload(testFirePayload(3))
	if _, err := ob.EnqueueSchedulerEvent("3:finding:42", "finding", body); err != nil {
		t.Fatalf("seed enqueue: %v", err)
	}
	var calls int
	sc := &Scheduler{outbox: ob, startRunFn: func(string, string, string, int64, bool, string, string) bool {
		calls++
		return true
	}}
	if n := sc.replayPendingSchedulerEvents(100); n != 0 {
		t.Fatalf("replay with failing delete+mark fired %d, want 0 (unretired)", n)
	}
	if calls != 1 {
		t.Fatalf("startRun calls = %d, want 1 (fire happened, retire failed)", calls)
	}
	if ob.pending() != 1 {
		t.Fatalf("pending = %d, want 1 (row survives failed delete+mark)", ob.pending())
	}
	delete(ob.failDelete, "3:finding:42")
	delete(ob.failMark, "3:finding:42")
	if n := sc.replayPendingSchedulerEvents(100); n != 0 {
		t.Fatalf("recovery replay fired %d, want 0 (recent-fired dedup)", n)
	}
	if calls != 1 {
		t.Fatalf("startRun calls = %d, want 1 (dedup deletes without refiring)", calls)
	}
	if ob.pending() != 0 {
		t.Fatalf("pending after dedup delete = %d, want 0", ob.pending())
	}
}

// SV-4 pass-4 (b): the tick sweep GCs fired rows older than 24h via
// DeleteFiredSchedulerEvents, at most once per tick (step resets the guard);
// pending and recently-fired rows survive.
func TestSchedulerGCFiredEventsOncePerTick(t *testing.T) {
	ob := newFakeSchedulerOutbox()
	now := time.Date(2026, 12, 12, 1, 0, 0, 0, time.UTC)
	ob.firedRows["old"] = now.Add(-48 * time.Hour)
	ob.firedRows["recent"] = now.Add(-time.Hour)
	sc := &Scheduler{outbox: ob}

	if n := sc.gcFiredSchedulerEvents(now); n != 1 {
		t.Fatalf("GC deleted %d, want 1 (old fired row only)", n)
	}
	if len(ob.gcCutoffs) != 1 || !ob.gcCutoffs[0].Equal(now.Add(-24*time.Hour)) {
		t.Fatalf("gcCutoffs = %v, want exactly [now-24h]", ob.gcCutoffs)
	}
	if _, ok := ob.firedRows["recent"]; !ok {
		t.Fatal("recently-fired row was GC'd, want kept")
	}
	// Same tick: a second call must not sweep again.
	if n := sc.gcFiredSchedulerEvents(now); n != 0 || len(ob.gcCutoffs) != 1 {
		t.Fatalf("second GC in same tick = %d deleted, cutoffs=%v, want 0/1 calls", n, ob.gcCutoffs)
	}
	// Next tick (step() resets firedGCDone): sweeps once more, deletes nothing.
	sc.firedGCDone = false
	if n := sc.gcFiredSchedulerEvents(now); n != 0 || len(ob.gcCutoffs) != 2 {
		t.Fatalf("next-tick GC = %d deleted, cutoffs=%d calls, want 0/2", n, len(ob.gcCutoffs))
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
		// Each failed attempt claims the row (60s lease, pass-5); expire the
		// claim so the next attempt is a fresh claim, as after lease lapse.
		ob.expireClaims()
		sc.replayPendingSchedulerEvents(10)
	}
	if ob.pending() != 0 {
		t.Fatalf("poison event still pending after cap; pending=%d", ob.pending())
	}
}

// SV-4 pass-5 claim lease: a row freshly claimed by another replica must be
// skipped (no fire) by this replay; once the lease lapses it is reclaimed
// and fired exactly once.
func TestSchedulerReplaySkipsFreshClaimOtherReplica(t *testing.T) {
	ob := newFakeSchedulerOutbox()
	body, _ := encodeSchedulerFirePayload(testFirePayload(3))
	if _, err := ob.EnqueueSchedulerEvent("3:finding:42", "finding", body); err != nil {
		t.Fatalf("seed enqueue: %v", err)
	}
	// Another replica claims the row first (lease live).
	claimed, err := ob.ClaimSchedulerEvent("3:finding:42", time.Minute)
	if err != nil || !claimed {
		t.Fatalf("seed claim = %v, %v; want true, nil", claimed, err)
	}
	var calls int
	sc := &Scheduler{outbox: ob, startRunFn: func(string, string, string, int64, bool, string, string) bool {
		calls++
		return true
	}}
	if n := sc.replayPendingSchedulerEvents(100); n != 0 {
		t.Fatalf("replay fired %d under a fresh foreign claim, want 0", n)
	}
	if calls != 0 {
		t.Fatalf("startRun calls = %d, want 0 (claim contention must skip)", calls)
	}
	if ob.pending() != 1 {
		t.Fatalf("pending = %d, want 1 (row untouched for the claim owner)", ob.pending())
	}
	// Lease lapses (claimer crashed without firing): reclaim and fire once.
	ob.expireClaims()
	if n := sc.replayPendingSchedulerEvents(100); n != 1 {
		t.Fatalf("stale-claim reclaim fired %d, want 1", n)
	}
	if calls != 1 {
		t.Fatalf("startRun calls = %d, want 1 (fired exactly once across replicas)", calls)
	}
	if ob.pending() != 0 {
		t.Fatalf("pending after reclaim fire = %d, want 0", ob.pending())
	}
	if len(ob.claimCalls) == 0 {
		t.Fatal("replay never claimed the row (claimCalls empty)")
	}
}

// SV-4 pass-5: a claim error must not fire the row unclaimed — skip and let
// the next tick retry.
func TestSchedulerReplayClaimErrorSkipsFire(t *testing.T) {
	ob := newFakeSchedulerOutbox()
	ob.failClaim["3:finding:42"] = true
	body, _ := encodeSchedulerFirePayload(testFirePayload(3))
	if _, err := ob.EnqueueSchedulerEvent("3:finding:42", "finding", body); err != nil {
		t.Fatalf("seed enqueue: %v", err)
	}
	var calls int
	sc := &Scheduler{outbox: ob, startRunFn: func(string, string, string, int64, bool, string, string) bool {
		calls++
		return true
	}}
	if n := sc.replayPendingSchedulerEvents(100); n != 0 {
		t.Fatalf("replay fired %d on claim error, want 0", n)
	}
	if calls != 0 || ob.pending() != 1 {
		t.Fatalf("calls=%d pending=%d, want 0/1 (skipped, row kept)", calls, ob.pending())
	}
}

// SV-4 pass-5 recent-fired dedup: a row reappearing in this process within
// the TTL after a successful fire (retire lost the race) is deleted without
// a second fire; an entry older than the TTL no longer dedups.
func TestSchedulerReplayRecentFiredDedupAndExpiry(t *testing.T) {
	ob := newFakeSchedulerOutbox()
	body, _ := encodeSchedulerFirePayload(testFirePayload(3))
	if _, err := ob.EnqueueSchedulerEvent("3:finding:42", "finding", body); err != nil {
		t.Fatalf("seed enqueue: %v", err)
	}
	var calls int
	sc := &Scheduler{outbox: ob, startRunFn: func(string, string, string, int64, bool, string, string) bool {
		calls++
		return true
	}}
	if n := sc.replayPendingSchedulerEvents(100); n != 1 {
		t.Fatalf("first replay fired %d, want 1", n)
	}
	// Row reappears (e.g. retire raced a re-enqueue/restore): deduped.
	if _, err := ob.EnqueueSchedulerEvent("3:finding:42", "finding", body); err != nil {
		t.Fatalf("re-enqueue: %v", err)
	}
	if n := sc.replayPendingSchedulerEvents(100); n != 0 {
		t.Fatalf("dedup replay fired %d, want 0", n)
	}
	if calls != 1 {
		t.Fatalf("startRun calls = %d, want 1 (recent-fired dedup)", calls)
	}
	if ob.pending() != 0 {
		t.Fatalf("pending after dedup = %d, want 0 (row deleted)", ob.pending())
	}
	// Entry ages past the TTL: the same key fires again (dedup is a bounded
	// in-process guard, not a permanent suppression).
	sc.recentFiredMu.Lock()
	sc.recentFired["3:finding:42"] = time.Now().Add(-schedulerRecentFiredTTL - time.Minute)
	sc.recentFiredMu.Unlock()
	if _, err := ob.EnqueueSchedulerEvent("3:finding:42", "finding", body); err != nil {
		t.Fatalf("re-enqueue after TTL: %v", err)
	}
	if n := sc.replayPendingSchedulerEvents(100); n != 1 {
		t.Fatalf("post-TTL replay fired %d, want 1", n)
	}
	if calls != 2 {
		t.Fatalf("startRun calls = %d, want 2 (TTL expiry re-allows the fire)", calls)
	}
}
