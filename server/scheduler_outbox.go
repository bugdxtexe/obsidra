package server

import (
	"encoding/json"
	"fmt"
	"log"
	"time"

	"obsidra/db"
)

// SV-4 (pass 3): scheduler fire paths go through a persistent outbox so a crash
// between "decide to fire" and "fire" cannot lose the event. The scan enqueues
// first (deduped by trigger+event key), advances its watermark only past events
// whose fires are all enqueued, and a replay pass fires pending rows.
// SV-4 pass-4: fired rows are GC'd by a bounded once-per-tick sweep
// (DeleteFiredSchedulerEvents, now-24h).
// SV-4 pass-5: replay first claims each row under a 60s lease (db schema v50
// claimed_at) so two live replicas cannot fire the same pending row
// concurrently — a failed claim skips the row, and PendingSchedulerEvents
// re-surfaces it once the claim goes stale. Replay also keeps an in-process
// recent-fired map (key → fire time, 5-min TTL): a row this process already
// fired successfully within the TTL is retired without re-firing, which
// covers the mark+delete-both-failed retire failure without a duplicate.
// SV-4 pass-6 (consumer-side dedup): a successful replay fire now MARKS its
// row fired and RETAINS it — delete is only the fallback when the mark
// errors (poison/undecodable rows still delete outright). The retained fired
// row is cross-restart dedup evidence: on the enqueue side, an
// EnqueueSchedulerEvent conflict (inserted=false) consults
// GetSchedulerEvent — a row with FiredAt set (within the 24h GC retention)
// is a dedup hit and the fire is skipped entirely (still counts as ensured,
// so scan watermarks advance); a pending/claimed row takes the normal
// replay path. The in-memory recent-fired map stays as the fast path on
// both sides. Retention is enforced by the GC sweep: once the aged fired
// row is swept, the same key may enqueue and fire again.
// Crash windows (tightened, NOT eliminated):
//   - between enqueue and fire: replay fires it — NOT lost (this is the fix);
//   - between fire-return and mark completing, IF the process crashes in
//     that window (milliseconds): the row stays pending (claimed), the claim
//     ages out after the lease, and a restarted process (empty recent-fired
//     map) may fire it once more — the remaining at-least-once residual,
//     now bounded by retained fired keys (any fire whose mark landed can
//     never duplicate again, including across restarts and re-enqueue
//     attempts, until the 24h GC) plus the trigger-queue merge modes;
//   - a fire slower than the 60s lease: another replica can reclaim the
//     still-in-flight row and fire it too. Fires are idempotent-ish agent
//     runs; duplicate suppression also lives in the trigger queue merge modes.
//
// The db lane owns the store (schema v50 + pass-6 GetSchedulerEvent:
// EnqueueSchedulerEvent / GetSchedulerEvent / PendingSchedulerEvents /
// ClaimSchedulerEvent / MarkSchedulerEventFired / DeleteSchedulerEvent /
// DeleteFiredSchedulerEvents on *db.DB, type
// db.SchedulerEvent{Key,Kind,Payload,CreatedAt,FiredAt}; mark stamps fired_at
// in place). The scheduler consumes it through schedulerOutboxIface so tests run
// against a fake store without PG. A nil pg (or a Scheduler built without one,
// as in unit tests) falls back to the pass-2 inline path (fire-then-persist,
// advance-on-success) — never to silent loss.

type schedulerEventRow struct {
	Key     string
	Kind    string
	Payload string
	// FiredAt is nil while pending; set on a fired-retained row (pass-6).
	FiredAt *time.Time
}

type schedulerOutboxIface interface {
	EnqueueSchedulerEvent(key, kind, payload string) (bool, error)
	GetSchedulerEvent(key string) (*schedulerEventRow, error)
	PendingSchedulerEvents(limit int) ([]schedulerEventRow, error)
	ClaimSchedulerEvent(key string, lease time.Duration) (bool, error)
	MarkSchedulerEventFired(key string) error
	DeleteSchedulerEvent(key string) error
	DeleteFiredSchedulerEvents(before time.Time) (int64, error)
}

// schedulerFirePayload is everything a replay needs to re-issue a fire without
// re-deriving it from the source event (which may be gone by then).
type schedulerFirePayload struct {
	TriggerID int64  `json:"trigger_id,omitempty"`
	Kind      string `json:"kind,omitempty"`
	AgentKey  string `json:"agent_key"`
	Title     string `json:"title"`
	Message   string `json:"message"`
	TaskID    int64  `json:"task_id"`
	Mergeable bool   `json:"mergeable"`
	TaskDesc  string `json:"task_desc"`
	TaskGoal  string `json:"task_goal"`
}

// triggerFire is one deduped fire: key = "<triggerID>:<kind>:<event identity>".
type triggerFire struct {
	Key     string
	Payload schedulerFirePayload
}

const (
	// schedulerReplayLimit bounds rows fired per replay pass so a huge backlog
	// cannot starve the tick that enqueues more.
	schedulerReplayLimit = 200
	// schedulerReplayMaxFails deletes a pending event after this many failed
	// fire attempts (agent deleted, queue permanently refusing) so one poison
	// row cannot log-and-retry forever.
	schedulerReplayMaxFails = 12
	// schedulerFiredGCMaxAge bounds the once-per-tick fired-row sweep: rows
	// marked fired (the normal pass-6 retire path) more than this long ago are
	// deleted. 24h is also the cross-restart dedup retention window: a fired
	// key dedups against its retained row until this sweep removes it.
	schedulerFiredGCMaxAge = 24 * time.Hour
	// schedulerClaimLease is the SV-4 pass-5 per-row claim lease: replay claims
	// a pending row for this long before firing; a second replica's claim
	// fails (and the row is skipped) until the lease lapses. Matches the
	// db stale-claim window in PendingSchedulerEvents (60s).
	schedulerClaimLease = 60 * time.Second
	// schedulerRecentFiredTTL bounds the in-process recent-fired dedup map:
	// a key fired successfully within this window is deleted without
	// re-firing if its row is seen again; older entries are pruned.
	schedulerRecentFiredTTL = 5 * time.Minute
)

func encodeSchedulerFirePayload(p schedulerFirePayload) (string, error) {
	b, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// schedulerOutboxFor returns the persistent outbox over pg (db lane, schema
// v50 + pass-6 GetSchedulerEvent). Successful fires mark their row fired and
// retain it (pass-6); delete is the fallback when the mark errors. An enqueue
// of an already-handled key dedups to (false, nil) while pending/fired —
// dispatch then consults GetSchedulerEvent to tell "already fired" (skip
// the fire, ensured) from "pending" (normal replay path).
func schedulerOutboxFor(pg *db.DB) schedulerOutboxIface {
	if pg == nil {
		return nil
	}
	return dbSchedulerOutbox{pg: pg}
}

type dbSchedulerOutbox struct{ pg *db.DB }

func (o dbSchedulerOutbox) EnqueueSchedulerEvent(key, kind, payload string) (bool, error) {
	return o.pg.EnqueueSchedulerEvent(key, kind, payload)
}

func (o dbSchedulerOutbox) GetSchedulerEvent(key string) (*schedulerEventRow, error) {
	ev, err := o.pg.GetSchedulerEvent(key)
	if err != nil || ev == nil {
		return nil, err
	}
	return &schedulerEventRow{Key: ev.Key, Kind: ev.Kind, Payload: ev.Payload, FiredAt: ev.FiredAt}, nil
}

func (o dbSchedulerOutbox) PendingSchedulerEvents(limit int) ([]schedulerEventRow, error) {
	rows, err := o.pg.PendingSchedulerEvents(limit)
	if err != nil {
		return nil, err
	}
	out := make([]schedulerEventRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, schedulerEventRow{Key: r.Key, Kind: r.Kind, Payload: r.Payload, FiredAt: r.FiredAt})
	}
	return out, nil
}

func (o dbSchedulerOutbox) ClaimSchedulerEvent(key string, lease time.Duration) (bool, error) {
	return o.pg.ClaimSchedulerEvent(key, lease)
}

func (o dbSchedulerOutbox) MarkSchedulerEventFired(key string) error {
	return o.pg.MarkSchedulerEventFired(key)
}

func (o dbSchedulerOutbox) DeleteSchedulerEvent(key string) error {
	return o.pg.DeleteSchedulerEvent(key)
}

func (o dbSchedulerOutbox) DeleteFiredSchedulerEvents(before time.Time) (int64, error) {
	return o.pg.DeleteFiredSchedulerEvents(before)
}

// startTriggeredRun is the scheduler's fire seam (fakeable in tests).
func (sc *Scheduler) startTriggeredRun(agentKey, title, message string, taskID int64, mergeable bool, taskDesc, taskGoal string) bool {
	if sc.startRunFn != nil {
		return sc.startRunFn(agentKey, title, message, taskID, mergeable, taskDesc, taskGoal)
	}
	if sc.s == nil {
		return false
	}
	return sc.s.StartTriggeredRun(agentKey, title, message, taskID, mergeable, taskDesc, taskGoal)
}

// dispatchFires ensures every fire in fires will happen exactly-once-ish:
// with an outbox it enqueues them (deduped by key; a key already fired by this
// tick's replay counts as ensured without re-enqueueing); without one it fires
// inline (pass-2 behaviour). Returns false at the first fire that could not be
// ensured — callers must not advance watermarks / count attempts past it.
//
// Pass-6 consumer-side dedup: an enqueue conflict (inserted=false) consults
// GetSchedulerEvent. A retained row with FiredAt set means this fire already
// happened (possibly by a previous process incarnation) — skip it entirely
// and count it ensured. A pending/claimed row takes the normal replay path.
// A Get error or a vanished row (nil, nil) cannot distinguish the two, so
// the fire is NOT ensured and the scan retries next tick.
func (sc *Scheduler) dispatchFires(fires []triggerFire) bool {
	for _, f := range fires {
		if sc.replayedKeys[f.Key] {
			continue
		}
		// Pass-5/6 fast path: this process already fired the key successfully
		// (its retire may have failed, leaving the row pending) — ensured
		// without touching the store. Replay's own recent-fired check is the
		// backstop for rows seen there first.
		if sc.recentlyFired(f.Key, time.Now()) {
			continue
		}
		if sc.outbox != nil {
			payload, err := encodeSchedulerFirePayload(f.Payload)
			if err != nil {
				log.Printf("[scheduler] encode fire %s: %v", f.Key, err)
				return false
			}
			inserted, err := sc.outbox.EnqueueSchedulerEvent(f.Key, f.Payload.Kind, payload)
			if err != nil {
				log.Printf("[scheduler] enqueue fire %s: %v", f.Key, err)
				return false
			}
			if !inserted {
				existing, gerr := sc.outbox.GetSchedulerEvent(f.Key)
				if gerr != nil {
					log.Printf("[scheduler] get outbox event %s after dedup conflict: %v; not ensured (retry next tick)", f.Key, gerr)
					return false
				}
				if existing == nil {
					// Vanished between conflict and lookup (GC/delete race):
					// cannot tell fired from pending — not ensured; the next
					// tick re-dispatches and enqueues fresh.
					log.Printf("[scheduler] outbox event %s vanished after dedup conflict; not ensured (retry next tick)", f.Key)
					return false
				}
				if existing.FiredAt != nil {
					// Dedup hit: already fired, row retained within the GC
					// retention window. Skip the fire entirely.
					if sc.replayedKeys == nil {
						sc.replayedKeys = map[string]bool{}
					}
					sc.replayedKeys[f.Key] = true
				}
				// Pending/claimed row (FiredAt nil): ensured via the replay
				// pass, which fires it this tick (post-scan replay).
			}
			continue
		}
		p := f.Payload
		if !sc.startTriggeredRun(p.AgentKey, p.Title, p.Message, p.TaskID, p.Mergeable, p.TaskDesc, p.TaskGoal) {
			return false
		}
	}
	return true
}

// scanAdvance walks events in order, dispatching each event's fires, and
// returns the watermark advanced to: it moves past an event only when that
// event's fires were all ensured, and stops at the first failure so the event
// retries next tick (SV-4 advance-on-success, now enqueue-gated).
func scanAdvance[T any](events []T, last int64, nodeID func(T) int64, firesFor func(T) []triggerFire, dispatch func([]triggerFire) bool) int64 {
	advanced := last
	for _, e := range events {
		if fires := firesFor(e); len(fires) > 0 && !dispatch(fires) {
			break
		}
		if id := nodeID(e); id > advanced {
			advanced = id
		}
	}
	return advanced
}

// gcFiredSchedulerEvents sweeps fired outbox rows older than
// schedulerFiredGCMaxAge (the retained fired rows from the pass-6 retire path).
// Bounded to at most one sweep per tick: step() resets firedGCDone at tick
// start and calls this once. Logs only when rows were deleted or the sweep
// failed — the tick is 5s, so logging a zero sweep every tick would spam.
func (sc *Scheduler) gcFiredSchedulerEvents(now time.Time) int64 {
	if sc.outbox == nil || sc.firedGCDone {
		return 0
	}
	sc.firedGCDone = true
	cutoff := now.Add(-schedulerFiredGCMaxAge)
	n, err := sc.outbox.DeleteFiredSchedulerEvents(cutoff)
	if err != nil {
		log.Printf("[scheduler] gc fired outbox events before %s: %v", cutoff.Format(time.RFC3339), err)
		return 0
	}
	if n > 0 {
		log.Printf("[scheduler] gc'd %d fired outbox events older than %s", n, schedulerFiredGCMaxAge)
	}
	return n
}

// recentlyFired reports whether key was fired successfully by this process
// within schedulerRecentFiredTTL. It opportunistically prunes expired
// entries on every call so the map cannot grow without bound.
func (sc *Scheduler) recentlyFired(key string, now time.Time) bool {
	sc.recentFiredMu.Lock()
	defer sc.recentFiredMu.Unlock()
	if sc.recentFired == nil {
		return false
	}
	for k, at := range sc.recentFired {
		if now.Sub(at) >= schedulerRecentFiredTTL {
			delete(sc.recentFired, k)
		}
	}
	at, ok := sc.recentFired[key]
	return ok && now.Sub(at) < schedulerRecentFiredTTL
}

// recordRecentlyFired stamps key's successful fire time in this process.
func (sc *Scheduler) recordRecentlyFired(key string, now time.Time) {
	sc.recentFiredMu.Lock()
	defer sc.recentFiredMu.Unlock()
	if sc.recentFired == nil {
		sc.recentFired = map[string]time.Time{}
	}
	sc.recentFired[key] = now
}

// replayPendingSchedulerEvents fires pending outbox rows and marks each
// fired row (retained for cross-restart dedup; delete is only the fallback
// when the mark fails).
// Interval fires also touch last_fire here (their scan-side touch would race
// the dedup slot). A row whose fire keeps failing is deleted after
// schedulerReplayMaxFails attempts. Runs at the start of every tick (crash
// recovery, before any watermark advances) and again after the scans so
// just-enqueued fires land in the same tick.
func (sc *Scheduler) replayPendingSchedulerEvents(limit int) int {
	if sc.outbox == nil {
		return 0
	}
	if sc.replayedKeys == nil {
		sc.replayedKeys = map[string]bool{}
	}
	if sc.replayFails == nil {
		sc.replayFails = map[string]int{}
	}
	pending, err := sc.outbox.PendingSchedulerEvents(limit)
	if err != nil {
		log.Printf("[scheduler] pending outbox events: %v", err)
		return 0
	}
	fired := 0
	for _, ev := range pending {
		// SV-4 pass-5 in-process dedup (checked first, before claiming): this
		// process already fired this key successfully within the TTL, so the
		// row's retire must have failed or raced — retire it (mark-first,
		// pass-6) without firing again instead of duplicating the agent run.
		if sc.recentlyFired(ev.Key, time.Now()) {
			log.Printf("[scheduler] outbox event %s already fired by this process within %s; retiring without re-firing", ev.Key, schedulerRecentFiredTTL)
			if err := sc.outbox.MarkSchedulerEventFired(ev.Key); err != nil {
				_ = sc.outbox.DeleteSchedulerEvent(ev.Key)
			}
			continue
		}
		// SV-4 pass-5 claim lease: only the claim holder fires. A failed
		// claim means another live replica owns the row (skip silently —
		// expected contention, would spam every tick) or the row vanished;
		// PendingSchedulerEvents re-surfaces it once the claim goes stale.
		claimed, err := sc.outbox.ClaimSchedulerEvent(ev.Key, schedulerClaimLease)
		if err != nil {
			log.Printf("[scheduler] claim outbox event %s: %v; skipping this pass", ev.Key, err)
			continue
		}
		if !claimed {
			continue
		}
		var p schedulerFirePayload
		if err := json.Unmarshal([]byte(ev.Payload), &p); err != nil {
			log.Printf("[scheduler] discard undecodable outbox event %s (kind %s): %v", ev.Key, ev.Kind, err)
			_ = sc.outbox.DeleteSchedulerEvent(ev.Key)
			continue
		}
		if p.Kind == "" {
			p.Kind = ev.Kind
		}
		if !sc.startTriggeredRun(p.AgentKey, p.Title, p.Message, p.TaskID, p.Mergeable, p.TaskDesc, p.TaskGoal) {
			sc.replayFails[ev.Key]++
			if sc.replayFails[ev.Key] >= schedulerReplayMaxFails {
				log.Printf("[scheduler] deleting poison outbox event %s (kind %s) after %d failed fires", ev.Key, p.Kind, sc.replayFails[ev.Key])
				_ = sc.outbox.DeleteSchedulerEvent(ev.Key)
				delete(sc.replayFails, ev.Key)
			} else {
				log.Printf("[scheduler] outbox event %s (kind %s) fire not enqueued; stays pending (attempt %d)", ev.Key, p.Kind, sc.replayFails[ev.Key])
			}
			continue
		}
		// Record the successful fire BEFORE retiring the row: if both the
		// mark and its delete fallback fail, the next replay's recent-fired
		// check retires the row without a duplicate fire (pass-5).
		sc.recordRecentlyFired(ev.Key, time.Now())
		if p.Kind == "interval" && p.TriggerID > 0 && sc.pg != nil {
			if err := sc.pg.TouchTriggerFire(p.TriggerID); err != nil {
				// At-least-once residual: the row is still retired below, so the
				// interval may fire once more next slot; log loudly.
				log.Printf("[scheduler] touch trigger %d after replayed interval fire: %v", p.TriggerID, err)
			}
		}
		// Pass-6 SV-4: MARK the row fired on successful fire and RETAIN it —
		// the stamped fired row is the cross-restart dedup evidence the
		// enqueue side consults, and the tick GC sweeps it once it ages past
		// schedulerFiredGCMaxAge (unchanged). Remaining at-least-once window:
		// a crash between the fire above returning true and this mark
		// completing — milliseconds — leaves the row pending; after the claim
		// lease lapses a restarted process (empty recent-fired map) may fire
		// it once more. If the mark itself fails (store hiccup), fall back to
		// deleting the row so it still leaves the pending set.
		if err := sc.outbox.MarkSchedulerEventFired(ev.Key); err != nil {
			log.Printf("[scheduler] mark outbox event %s fired: %v; falling back to delete", ev.Key, err)
			if derr := sc.outbox.DeleteSchedulerEvent(ev.Key); derr != nil {
				// Mark+delete both failed: fired but unretired. In this
				// process the recent-fired record above makes the next
				// replay retire the row without re-firing; only a process
				// crash before either retire lands leaves the cross-restart
				// duplicate window documented at the top of this file.
				log.Printf("[scheduler] delete outbox event %s: %v (recent-fired dedup will retire it next pass)", ev.Key, derr)
				continue
			}
		}
		sc.replayedKeys[ev.Key] = true
		delete(sc.replayFails, ev.Key)
		fired++
	}
	return fired
}

// enqueueWait is a tiny helper for tests/clock-free callers: the dedup key for
// an interval trigger's current due slot. Stable across rescans until the slot
// fires and last_fire moves.
func intervalSlotKey(triggerID int64, lastFire *time.Time) string {
	var slot int64
	if lastFire != nil {
		slot = lastFire.Unix()
	}
	return fmt.Sprintf("%d:interval:%d", triggerID, slot)
}
