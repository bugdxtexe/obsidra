package server

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

// fakeSchedulerOutbox is an in-memory schedulerOutboxIface for PG-free tests.
// Pass-6 SV-4: a successful fire MARKS the row fired and RETAINS it (firedAt
// stamped) as cross-restart dedup evidence until the 24h GC sweep; Delete is
// only the fallback when the mark fails (and for poison/undecodable rows).
// The fake mirrors the db table as one events map: a retained fired row still
// conflicts on Enqueue (ON CONFLICT (key) DO NOTHING over the whole table),
// is excluded from Pending, and cannot be claimed. Call logs pin the ordering.
// Pass-5 SV-4: ClaimSchedulerEvent mirrors the db lease (schema v50) in
// miniature — a fresh claim blocks a second claim until the lease ages out;
// claimedAt is cleared when the row is marked/deleted.
type fakeStoredEvent struct {
	row     schedulerEventRow
	firedAt *time.Time // nil = pending
}

type fakeSchedulerOutbox struct {
	events      map[string]*fakeStoredEvent
	order       []string
	failKeys    map[string]bool
	failDelete  map[string]bool
	failMark    map[string]bool
	failClaim   map[string]bool
	failGet     map[string]bool
	vanishOnGet map[string]bool // Get deletes the row and reports (nil, nil) once
	deleteCalls []string
	markCalls   []string
	claimCalls  []string
	claimedAt   map[string]time.Time
	gcCutoffs   []time.Time
	gcErr       error
	enqueues    int
}

func newFakeSchedulerOutbox() *fakeSchedulerOutbox {
	return &fakeSchedulerOutbox{
		events:      map[string]*fakeStoredEvent{},
		failKeys:    map[string]bool{},
		failDelete:  map[string]bool{},
		failMark:    map[string]bool{},
		failClaim:   map[string]bool{},
		failGet:     map[string]bool{},
		vanishOnGet: map[string]bool{},
		claimedAt:   map[string]time.Time{},
	}
}

// seedFired inserts an already-fired retained row (as a successful Mark leaves).
func (f *fakeSchedulerOutbox) seedFired(key string, firedAt time.Time) {
	if _, ok := f.events[key]; !ok {
		f.order = append(f.order, key)
	}
	at := firedAt
	f.events[key] = &fakeStoredEvent{row: schedulerEventRow{Key: key, Kind: "finding", Payload: "{}"}, firedAt: &at}
}

// restorePending inserts/revives a pending row directly, bypassing Enqueue
// dedup — simulates an externally restored pending row (recycle/restore),
// which a fired-retained key can no longer become through Enqueue itself.
func (f *fakeSchedulerOutbox) restorePending(key, kind, payload string) {
	if _, ok := f.events[key]; !ok {
		f.order = append(f.order, key)
	}
	delete(f.claimedAt, key)
	f.events[key] = &fakeStoredEvent{row: schedulerEventRow{Key: key, Kind: kind, Payload: payload}}
}

func (f *fakeSchedulerOutbox) firedAtOf(key string) *time.Time {
	if ev, ok := f.events[key]; ok {
		return ev.firedAt
	}
	return nil
}

func (f *fakeSchedulerOutbox) ClaimSchedulerEvent(key string, lease time.Duration) (bool, error) {
	f.claimCalls = append(f.claimCalls, key)
	if f.failClaim[key] {
		return false, errors.New("claim unavailable")
	}
	ev, ok := f.events[key]
	if !ok || ev.firedAt != nil {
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
	if _, ok := f.events[key]; ok {
		return false, nil // pending OR fired-retained row conflicts (db dedup)
	}
	f.events[key] = &fakeStoredEvent{row: schedulerEventRow{Key: key, Kind: kind, Payload: payload}}
	f.order = append(f.order, key)
	return true, nil
}

func (f *fakeSchedulerOutbox) GetSchedulerEvent(key string) (*schedulerEventRow, error) {
	if f.failGet[key] {
		return nil, errors.New("get unavailable")
	}
	if f.vanishOnGet[key] {
		// Row vanished between the enqueue conflict and this lookup
		// (GC/delete race): absent reads as (nil, nil), like sql.ErrNoRows.
		delete(f.vanishOnGet, key)
		delete(f.events, key)
		delete(f.claimedAt, key)
		return nil, nil
	}
	ev, ok := f.events[key]
	if !ok {
		return nil, nil
	}
	row := ev.row
	if ev.firedAt != nil {
		at := *ev.firedAt
		row.FiredAt = &at
	}
	return &row, nil
}

func (f *fakeSchedulerOutbox) PendingSchedulerEvents(limit int) ([]schedulerEventRow, error) {
	var out []schedulerEventRow
	for _, k := range f.order {
		if ev, ok := f.events[k]; ok && ev.firedAt == nil {
			out = append(out, ev.row)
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
	ev, ok := f.events[key]
	if !ok {
		return fmt.Errorf("mark scheduler event fired: key %q not found", key)
	}
	now := time.Now()
	ev.firedAt = &now // retained (pass-6): dedup evidence until GC
	delete(f.claimedAt, key)
	return nil
}

func (f *fakeSchedulerOutbox) DeleteSchedulerEvent(key string) error {
	f.deleteCalls = append(f.deleteCalls, key)
	if f.failDelete[key] {
		return errors.New("delete unavailable")
	}
	delete(f.events, key)
	delete(f.claimedAt, key)
	return nil
}

func (f *fakeSchedulerOutbox) DeleteFiredSchedulerEvents(before time.Time) (int64, error) {
	f.gcCutoffs = append(f.gcCutoffs, before)
	if f.gcErr != nil {
		return 0, f.gcErr
	}
	var n int64
	for k, ev := range f.events {
		if ev.firedAt != nil && ev.firedAt.Before(before) {
			delete(f.events, k)
			n++
		}
	}
	return n, nil
}

// pending counts unfired rows (fired-retained rows are not pending).
func (f *fakeSchedulerOutbox) pending() int {
	n := 0
	for _, ev := range f.events {
		if ev.firedAt == nil {
			n++
		}
	}
	return n
}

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

// SV-4 pass-6 (a): a successful replay fire must MARK the row fired and
// RETAIN it (cross-restart dedup evidence), not delete it. Delete is only
// the fallback when the mark fails.
func TestSchedulerReplayMarksFiredOnSuccessfulFire(t *testing.T) {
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
	if len(ob.markCalls) != 1 || ob.markCalls[0] != "3:finding:42" {
		t.Fatalf("markCalls = %v, want [3:finding:42] (mark on successful fire)", ob.markCalls)
	}
	if len(ob.deleteCalls) != 0 {
		t.Fatalf("deleteCalls = %v, want none when mark succeeds (row retained)", ob.deleteCalls)
	}
	if ob.pending() != 0 {
		t.Fatalf("pending after replay = %d, want 0", ob.pending())
	}
	if ob.firedAtOf("3:finding:42") == nil {
		t.Fatal("fired row not retained with FiredAt stamped (dedup evidence lost)")
	}
}

// SV-4 pass-6 (a): when the mark fails, replay falls back to DELETING the row
// so it still leaves the pending set instead of re-firing every tick.
func TestSchedulerReplayMarkFailureFallsBackToDelete(t *testing.T) {
	ob := newFakeSchedulerOutbox()
	ob.failMark["3:finding:42"] = true
	body, _ := encodeSchedulerFirePayload(testFirePayload(3))
	if _, err := ob.EnqueueSchedulerEvent("3:finding:42", "finding", body); err != nil {
		t.Fatalf("seed enqueue: %v", err)
	}
	sc := &Scheduler{outbox: ob, startRunFn: func(string, string, string, int64, bool, string, string) bool {
		return true
	}}
	if n := sc.replayPendingSchedulerEvents(100); n != 1 {
		t.Fatalf("replay fired %d, want 1 (delete fallback counts as fired)", n)
	}
	if len(ob.markCalls) != 1 || ob.markCalls[0] != "3:finding:42" {
		t.Fatalf("markCalls = %v, want one mark attempt [3:finding:42]", ob.markCalls)
	}
	if len(ob.deleteCalls) != 1 || ob.deleteCalls[0] != "3:finding:42" {
		t.Fatalf("deleteCalls = %v, want [3:finding:42] fallback", ob.deleteCalls)
	}
	if ob.pending() != 0 {
		t.Fatalf("pending after delete fallback = %d, want 0", ob.pending())
	}
	if _, err := ob.GetSchedulerEvent("3:finding:42"); err == nil {
		// Get on a deleted row is (nil, nil) absent — row must be gone.
		if ob.firedAtOf("3:finding:42") != nil {
			t.Fatal("fired row retained after delete fallback, want removed")
		}
	}
}

// SV-4 pass-5/6: if BOTH the mark and its delete fallback fail after a
// successful fire, the row stays pending — but this process recorded the
// fire in its recent-fired map, so the next replay retires the row
// (mark-first again) WITHOUT re-firing. (Pass-4 expected a duplicate fire
// here; the claim lease + recent-fired dedup close the in-process half of
// that window. The cross-restart half — crash between fire-return and
// retire, losing the in-memory map — remains documented in
// scheduler_outbox.go; once a mark lands, the retained fired row closes
// the cross-restart half too.)
func TestSchedulerReplayMarkAndDeleteFailureDedupedByRecentFired(t *testing.T) {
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
		t.Fatalf("pending = %d, want 1 (row survives failed mark+delete)", ob.pending())
	}
	delete(ob.failDelete, "3:finding:42")
	delete(ob.failMark, "3:finding:42")
	if n := sc.replayPendingSchedulerEvents(100); n != 0 {
		t.Fatalf("recovery replay fired %d, want 0 (recent-fired dedup)", n)
	}
	if calls != 1 {
		t.Fatalf("startRun calls = %d, want 1 (dedup retires without refiring)", calls)
	}
	if ob.pending() != 0 {
		t.Fatalf("pending after dedup retire = %d, want 0", ob.pending())
	}
	if ob.firedAtOf("3:finding:42") == nil {
		t.Fatal("dedup retire did not mark the row fired (retained evidence)")
	}
}

// SV-4 pass-4 (b): the tick sweep GCs fired rows older than 24h via
// DeleteFiredSchedulerEvents, at most once per tick (step resets the guard);
// pending and recently-fired rows survive.
func TestSchedulerGCFiredEventsOncePerTick(t *testing.T) {
	ob := newFakeSchedulerOutbox()
	now := time.Date(2026, 12, 12, 1, 0, 0, 0, time.UTC)
	ob.seedFired("old", now.Add(-48*time.Hour))
	ob.seedFired("recent", now.Add(-time.Hour))
	sc := &Scheduler{outbox: ob}

	if n := sc.gcFiredSchedulerEvents(now); n != 1 {
		t.Fatalf("GC deleted %d, want 1 (old fired row only)", n)
	}
	if len(ob.gcCutoffs) != 1 || !ob.gcCutoffs[0].Equal(now.Add(-24*time.Hour)) {
		t.Fatalf("gcCutoffs = %v, want exactly [now-24h]", ob.gcCutoffs)
	}
	if ob.firedAtOf("recent") == nil {
		t.Fatal("recently-fired row was GC'd, want kept")
	}
	if ob.firedAtOf("old") != nil {
		t.Fatal("old fired row survived GC, want deleted")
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

// SV-4 pass-5/6 recent-fired dedup: a pending row reappearing in this
// process within the TTL after a successful fire (retire lost the race) is
// retired without a second fire; an entry older than the TTL no longer
// dedups. (Pass-6: a normally-retired row is fired-retained, so a pending
// reappearance is simulated with restorePending — Enqueue alone can no
// longer resurrect a fired key, which is exactly the dedup being added.)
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
	// Row reappears pending (externally restored): deduped by recent-fired.
	ob.restorePending("3:finding:42", "finding", body)
	if n := sc.replayPendingSchedulerEvents(100); n != 0 {
		t.Fatalf("dedup replay fired %d, want 0", n)
	}
	if calls != 1 {
		t.Fatalf("startRun calls = %d, want 1 (recent-fired dedup)", calls)
	}
	if ob.pending() != 0 {
		t.Fatalf("pending after dedup = %d, want 0 (row retired)", ob.pending())
	}
	if ob.firedAtOf("3:finding:42") == nil {
		t.Fatal("dedup retire did not mark fired")
	}
	// Entry ages past the TTL: the same key fires again (dedup is a bounded
	// in-process guard, not a permanent suppression).
	sc.recentFiredMu.Lock()
	sc.recentFired["3:finding:42"] = time.Now().Add(-schedulerRecentFiredTTL - time.Minute)
	sc.recentFiredMu.Unlock()
	ob.restorePending("3:finding:42", "finding", body)
	if n := sc.replayPendingSchedulerEvents(100); n != 1 {
		t.Fatalf("post-TTL replay fired %d, want 1", n)
	}
	if calls != 2 {
		t.Fatalf("startRun calls = %d, want 2 (TTL expiry re-allows the fire)", calls)
	}
}

// SV-4 pass-6 cross-restart dedup (the new guarantee): instance 1 fires a key
// and marks its row fired (retained). A fresh Scheduler over the same store
// (process restart, empty recent-fired map) that re-dispatches the same key
// must NOT fire it again: Enqueue conflicts on the retained fired row, the
// consumer-side Get shows FiredAt set, and dispatch reports the fire ensured
// without any fire.
func TestSchedulerFiredKeyNotRefiredAcrossRestart(t *testing.T) {
	ob := newFakeSchedulerOutbox()
	body, _ := encodeSchedulerFirePayload(testFirePayload(3))
	key := "3:finding:42"
	if _, err := ob.EnqueueSchedulerEvent(key, "finding", body); err != nil {
		t.Fatalf("seed enqueue: %v", err)
	}
	calls1 := 0
	sc1 := &Scheduler{outbox: ob, startRunFn: func(string, string, string, int64, bool, string, string) bool {
		calls1++
		return true
	}}
	if n := sc1.replayPendingSchedulerEvents(100); n != 1 || calls1 != 1 {
		t.Fatalf("instance1 replay n=%d calls=%d, want 1/1", n, calls1)
	}
	if ob.firedAtOf(key) == nil {
		t.Fatal("instance1 fire did not retain a fired row")
	}

	// Restart: brand-new Scheduler (no recent-fired state) over the same store.
	calls2 := 0
	sc2 := &Scheduler{outbox: ob, startRunFn: func(string, string, string, int64, bool, string, string) bool {
		calls2++
		return true
	}}
	fire := triggerFire{Key: key, Payload: testFirePayload(3)}
	if !sc2.dispatchFires([]triggerFire{fire}) {
		t.Fatal("restart dispatch of fired key not ensured (fired-row dedup hit must count as ensured so watermarks advance)")
	}
	if n := sc2.replayPendingSchedulerEvents(100); n != 0 {
		t.Fatalf("restart replay fired %d, want 0", n)
	}
	if calls2 != 0 {
		t.Fatalf("restart instance fired %d times, want 0 (cross-restart duplicate)", calls2)
	}
	if calls1 != 1 {
		t.Fatalf("instance1 calls = %d, want 1", calls1)
	}
	if ob.pending() != 0 {
		t.Fatalf("pending = %d, want 0 (fired row retained, not pending)", ob.pending())
	}
}

// SV-4 pass-6 enqueue-side normal path: when Enqueue conflicts on a still
// PENDING row (not yet fired), dispatch still counts the fire ensured and
// the replay pass fires it exactly once — the fired/pending distinction the
// Get consult exists for.
func TestSchedulerDispatchPendingRowGoesThroughReplay(t *testing.T) {
	ob := newFakeSchedulerOutbox()
	body, _ := encodeSchedulerFirePayload(testFirePayload(3))
	key := "3:finding:42"
	if _, err := ob.EnqueueSchedulerEvent(key, "finding", body); err != nil {
		t.Fatalf("seed enqueue: %v", err)
	}
	var calls int
	sc := &Scheduler{outbox: ob, startRunFn: func(string, string, string, int64, bool, string, string) bool {
		calls++
		return true
	}}
	fire := triggerFire{Key: key, Payload: testFirePayload(3)}
	if !sc.dispatchFires([]triggerFire{fire}) {
		t.Fatal("dispatch against pending row not ensured")
	}
	if calls != 0 {
		t.Fatalf("dispatch fired inline %d times, want 0 (outbox path fires via replay)", calls)
	}
	if n := sc.replayPendingSchedulerEvents(100); n != 1 || calls != 1 {
		t.Fatalf("replay n=%d calls=%d, want 1/1 (pending row fires once)", n, calls)
	}
}

// SV-4 pass-6: if the dedup consult (GetSchedulerEvent) errors after an
// enqueue conflict, the consumer cannot tell fired from pending — dispatch
// must NOT report ensured (watermark stays put, scan retries next tick).
func TestSchedulerDispatchDedupGetErrorNotEnsured(t *testing.T) {
	ob := newFakeSchedulerOutbox()
	key := "3:finding:42"
	ob.seedFired(key, time.Now())
	ob.failGet[key] = true
	sc := &Scheduler{outbox: ob}
	fire := triggerFire{Key: key, Payload: testFirePayload(3)}
	if sc.dispatchFires([]triggerFire{fire}) {
		t.Fatal("dispatch ensured despite Get error on dedup consult, want not-ensured")
	}
}

// SV-4 pass-6: a fired row that vanishes between the enqueue conflict and
// the Get (GC/delete race, absent = nil,nil) is likewise not ensured — the
// next tick's scan re-dispatches and Enqueues fresh. Failing closed here
// (rather than guessing fired) is what keeps the event from being lost.
func TestSchedulerDispatchDedupVanishedRowNotEnsured(t *testing.T) {
	ob := newFakeSchedulerOutbox()
	key := "3:finding:42"
	ob.seedFired(key, time.Now())
	ob.vanishOnGet[key] = true
	sc := &Scheduler{outbox: ob}
	fire := triggerFire{Key: key, Payload: testFirePayload(3)}
	if sc.dispatchFires([]triggerFire{fire}) {
		t.Fatal("dispatch ensured for vanished dedup row, want not-ensured (retry next tick)")
	}
	// Retry path: the row is gone now, so a fresh dispatch enqueues it.
	if !sc.dispatchFires([]triggerFire{fire}) {
		t.Fatal("retry dispatch after vanish not ensured")
	}
	if ob.pending() != 1 {
		t.Fatalf("pending = %d, want 1 (re-enqueued after vanish)", ob.pending())
	}
}

// SV-4 pass-6 recent-fired fast path on the enqueue side: this process
// already fired the key (retire failed both ways, row still pending), so a
// re-dispatch is ensured from the in-memory map WITHOUT touching Enqueue.
func TestSchedulerDispatchRecentFiredFastPathSkipsEnqueue(t *testing.T) {
	ob := newFakeSchedulerOutbox()
	ob.failMark["3:finding:42"] = true
	ob.failDelete["3:finding:42"] = true
	body, _ := encodeSchedulerFirePayload(testFirePayload(3))
	key := "3:finding:42"
	if _, err := ob.EnqueueSchedulerEvent(key, "finding", body); err != nil {
		t.Fatalf("seed enqueue: %v", err)
	}
	var calls int
	sc := &Scheduler{outbox: ob, startRunFn: func(string, string, string, int64, bool, string, string) bool {
		calls++
		return true
	}}
	sc.replayPendingSchedulerEvents(100) // fires; mark+delete both fail; recent-fired recorded
	if calls != 1 {
		t.Fatalf("calls = %d, want 1 (fire happened, retire failed)", calls)
	}
	enqueuesBefore := ob.enqueues
	fire := triggerFire{Key: key, Payload: testFirePayload(3)}
	if !sc.dispatchFires([]triggerFire{fire}) {
		t.Fatal("recent-fired fast-path dispatch not ensured")
	}
	if ob.enqueues != enqueuesBefore {
		t.Fatalf("enqueues %d -> %d, want unchanged (fast path must skip Enqueue)", enqueuesBefore, ob.enqueues)
	}
	if calls != 1 {
		t.Fatalf("calls = %d, want 1 (fast path must not refire)", calls)
	}
}

// SV-4 pass-6 retention bound: a fired key dedups only while its retained
// row survives the 24h GC. Once the sweep removes the aged fired row, the
// same key enqueues and fires again on a fresh instance.
func TestSchedulerFiredKeyRefiresOnlyAfterGC(t *testing.T) {
	ob := newFakeSchedulerOutbox()
	body, _ := encodeSchedulerFirePayload(testFirePayload(3))
	key := "3:finding:42"
	if _, err := ob.EnqueueSchedulerEvent(key, "finding", body); err != nil {
		t.Fatalf("seed enqueue: %v", err)
	}
	calls1 := 0
	sc1 := &Scheduler{outbox: ob, startRunFn: func(string, string, string, int64, bool, string, string) bool {
		calls1++
		return true
	}}
	if n := sc1.replayPendingSchedulerEvents(100); n != 1 || calls1 != 1 {
		t.Fatalf("instance1 replay n=%d calls=%d, want 1/1", n, calls1)
	}
	// Age the retained fired row past the 24h GC cutoff; fresh instance
	// alone (pre-GC) must still dedup.
	if ev := ob.events[key]; ev == nil || ev.firedAt == nil {
		t.Fatal("fired row missing before ageing")
	} else {
		aged := time.Now().Add(-schedulerFiredGCMaxAge - time.Hour)
		ev.firedAt = &aged
	}
	calls2 := 0
	sc2 := &Scheduler{outbox: ob, startRunFn: func(string, string, string, int64, bool, string, string) bool {
		calls2++
		return true
	}}
	fire := triggerFire{Key: key, Payload: testFirePayload(3)}
	if !sc2.dispatchFires([]triggerFire{fire}) {
		t.Fatal("pre-GC dispatch not ensured (aged-but-retained fired row still dedups)")
	}
	if n := sc2.replayPendingSchedulerEvents(100); n != 0 || calls2 != 0 {
		t.Fatalf("pre-GC replay n=%d calls=%d, want 0/0", n, calls2)
	}
	// GC sweep removes the aged fired row; the key may fire again now.
	if n := sc2.gcFiredSchedulerEvents(time.Now()); n != 1 {
		t.Fatalf("GC deleted %d, want 1 (aged fired row)", n)
	}
	if len(ob.gcCutoffs) == 0 {
		t.Fatal("GC never called DeleteFiredSchedulerEvents")
	}
	sc3 := &Scheduler{outbox: ob, startRunFn: sc2.startRunFn}
	if !sc3.dispatchFires([]triggerFire{fire}) {
		t.Fatal("post-GC dispatch not ensured")
	}
	if n := sc3.replayPendingSchedulerEvents(100); n != 1 || calls2 != 1 {
		t.Fatalf("post-GC replay n=%d calls=%d, want 1/1 (key fires again after retention expiry)", n, calls2)
	}
}
